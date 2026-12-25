"""Open or update the fix as a GitLab merge request (FR-27, FR-28, FR-30), for `fix --open-pr`.

The same calls as `github.GitHub` that `push_pr` makes, against the GitLab REST API (v4,
gitlab.com or self-managed). Merge requests come back in GitHub's shape (`number`,
`html_url`, `body`, `head.ref`, `labels[].name`), so idempotency and the open-MR limit work
unchanged. Writes only to `posturanet/...` branches and the MR itself; never merges, approves
or pushes to the base branch.

`verify` reads the merge request and, on a regression, opens the revert MR. The contract check
is a commit status (`failed` for BLOCK and UNKNOWN) and one sticky MR note.
"""

from __future__ import annotations

import base64
from typing import Any
from urllib.parse import quote

import httpx

from posturanet.errors import StageStop

DEFAULT_URL = "https://gitlab.com"


def _q(text: str) -> str:
    return quote(text, safe="")


def _title(title: str, draft: bool) -> str:
    """GitLab marks a merge request as a draft by its title."""
    return f"Draft: {title}" if draft else title


class GitLab:
    def __init__(
        self, token: str, project: str, url: str = DEFAULT_URL, client: httpx.Client | None = None
    ) -> None:
        self.project = project
        self.base = f"/projects/{_q(project)}"
        self.http = client or httpx.Client(base_url=url.rstrip("/") + "/api/v4", timeout=30.0)
        self.headers = {"Authorization": f"Bearer {token}", "User-Agent": "posturanet"}

    def _req(self, method: str, path: str, **kw: Any) -> httpx.Response:
        try:
            resp = self.http.request(method, self.base + path, headers=self.headers, **kw)
        except httpx.HTTPError as exc:
            raise StageStop("deliver", f"GitLab request failed: {exc.__class__.__name__}") from exc
        if resp.status_code in (401, 403):
            raise StageStop(
                "deliver",
                f"GitLab refused {method} {path.split('?')[0]} ({resp.status_code})",
                ["the token needs the api scope and the Developer role on this project"],
            )
        return resp

    def _ok(self, resp: httpx.Response, what: str) -> Any:
        if resp.status_code >= 300:
            raise StageStop("deliver", f"GitLab could not {what} ({resp.status_code})")
        return resp.json() if resp.content else None

    @staticmethod
    def _as_pr(mr: dict[str, Any]) -> dict[str, Any]:
        return {
            "number": mr["iid"],
            "html_url": mr["web_url"],
            "body": mr.get("description") or "",
            "head": {"ref": mr["source_branch"]},
            "labels": [{"name": name} for name in mr.get("labels", [])],
            # GitHub's shape for verify: a merged PR is "closed" with merged_at set
            "state": "open" if mr.get("state") == "opened" else "closed",
            "merged_at": mr.get("merged_at"),
            # shortcut: a fast-forward merge has neither, so verify can't revert it; stops instead
            "merge_commit_sha": mr.get("merge_commit_sha") or mr.get("squash_commit_sha"),
        }

    def _pages(self, path: str, what: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while True:
            sep = "&" if "?" in path else "?"
            data = self._ok(self._req("GET", f"{path}{sep}per_page=100&page={page}"), what)
            out += data
            if len(data) < 100:
                return out
            page += 1

    def get_pr(self, number: int) -> dict[str, Any]:
        mr = self._ok(
            self._req("GET", f"/merge_requests/{number}"), f"read merge request !{number}"
        )
        return self._as_pr(mr)

    def pr_files(self, number: int) -> list[dict[str, Any]]:
        diffs = self._pages(f"/merge_requests/{number}/diffs", f"list files of !{number}")
        return [
            {
                "filename": d["new_path"],
                "status": "renamed"
                if d.get("renamed_file")
                else "added"
                if d.get("new_file")
                else "removed"
                if d.get("deleted_file")
                else "modified",
            }
            for d in diffs
        ]

    def first_parent(self, sha: str) -> str:
        data = self._ok(self._req("GET", f"/repository/commits/{sha}"), f"read commit {sha[:8]}")
        return str(data["parent_ids"][0])

    def create_check_run(self, payload: dict[str, Any]) -> dict[str, Any]:
        """The contract check as a commit status. UNKNOWN is `failed` too: never shown green."""
        state = "success" if payload.get("conclusion") == "success" else "failed"
        self._ok(
            self._req(
                "POST",
                f"/statuses/{payload['head_sha']}",
                json={
                    "state": state,
                    "name": payload["name"],
                    "description": str(payload["output"]["title"])[:255],
                },
            ),
            "set the commit status",
        )
        return {"html_url": ""}

    def upsert_comment(self, number: int, marker: str, body: str, *, create: bool) -> str | None:
        """Edit the MR note starting with `marker`, or post one if `create`. Returns its URL."""
        path = f"/merge_requests/{number}/notes"
        notes = self._pages(f"{path}?sort=asc", f"list notes on !{number}")
        mine = next((n for n in notes if str(n.get("body", "")).startswith(marker)), None)
        if mine is not None:
            resp = self._req("PUT", f"{path}/{mine['id']}", json={"body": body})
        elif create:
            resp = self._req("POST", path, json={"body": body})
        else:
            return None
        note = self._ok(resp, "comment on the merge request")
        return f"!{number}#note_{note['id']}"

    def open_prs(self) -> list[dict[str, Any]]:
        mrs = self._pages("/merge_requests?state=opened", "list merge requests")
        return [self._as_pr(mr) for mr in mrs]

    def ref_sha(self, branch: str) -> str:
        data = self._ok(self._req("GET", f"/repository/branches/{_q(branch)}"), f"read {branch}")
        return str(data["commit"]["id"])

    def set_branch(self, branch: str, sha: str, *, exists: bool) -> None:
        if not branch.startswith("posturanet/"):
            raise StageStop("deliver", f"refusing to write to {branch}: not a PosturaNet branch")
        if exists:  # GitLab has no force-update of a ref: recreate our own branch
            resp = self._req("DELETE", f"/repository/branches/{_q(branch)}")
            if resp.status_code not in (204, 404):
                self._ok(resp, f"reset {branch}")
        resp = self._req("POST", "/repository/branches", params={"branch": branch, "ref": sha})
        if resp.status_code == 400 and not exists:  # left over from an earlier run
            self.set_branch(branch, sha, exists=True)
            return
        self._ok(resp, f"create {branch}")

    def get_file(self, path: str, ref: str) -> tuple[str | None, str | None]:
        resp = self._req("GET", f"/repository/files/{_q(path)}", params={"ref": ref})
        if resp.status_code == 404:
            return None, None
        data = self._ok(resp, f"read {path}")
        return base64.b64decode(data["content"]).decode("utf-8"), str(data["blob_id"])

    def put_file(self, path: str, branch: str, content: str, message: str) -> None:
        existing, _ = self.get_file(path, branch)
        payload = {
            "branch": branch,
            "commit_message": message,
            "encoding": "base64",
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
        }
        method = "POST" if existing is None else "PUT"
        self._ok(self._req(method, f"/repository/files/{_q(path)}", json=payload), f"write {path}")

    def delete_file(self, path: str, branch: str, message: str) -> None:
        existing, _ = self.get_file(path, branch)
        if existing is None:
            return
        self._ok(
            self._req(
                "DELETE",
                f"/repository/files/{_q(path)}",
                json={"branch": branch, "commit_message": message},
            ),
            f"delete {path}",
        )

    def create_pr(
        self, title: str, body: str, head: str, base: str, *, draft: bool = False
    ) -> dict[str, Any]:
        mr = self._ok(
            self._req(
                "POST",
                "/merge_requests",
                json={
                    "source_branch": head,
                    "target_branch": base,
                    "title": _title(title, draft),
                    "description": body,
                    "remove_source_branch": True,
                },
            ),
            "open the merge request",
        )
        return self._as_pr(mr)

    def update_pr(self, number: int, title: str, body: str, *, draft: bool = False) -> None:
        self._ok(
            self._req(
                "PUT",
                f"/merge_requests/{number}",
                json={"title": _title(title, draft), "description": body},
            ),
            "update the merge request",
        )

    def add_labels(self, number: int, labels: list[str]) -> None:
        if labels:
            self._ok(
                self._req(
                    "PUT", f"/merge_requests/{number}", json={"add_labels": ",".join(labels)}
                ),
                "label the merge request",
            )
