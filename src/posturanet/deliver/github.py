"""Open or update the fix PR through the GitHub REST API (FR-27, FR-28, FR-30; architecture doc 10).

Writes only to a `posturanet/...` branch and the PR itself. Never merges, approves or pushes
to the base branch.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpx

from posturanet.deliver import pr_body
from posturanet.deliver.idempotency import finding_in, finding_tag, key_in
from posturanet.errors import StageStop
from posturanet.proposal import Proposal

if TYPE_CHECKING:
    from posturanet.deliver.gitlab import GitLab

API = "https://api.github.com"


def api_base() -> str:
    """GitHub Actions sets GITHUB_API_URL, including on GitHub Enterprise Server
    (`https://HOST/api/v3`), so fix PRs and check runs go to the customer's own server."""
    return os.environ.get("GITHUB_API_URL") or API


@dataclass
class Delivery:
    url: str
    number: int
    action: str  # "opened" | "updated" | "unchanged"
    branch: str


class GitHub:
    def __init__(self, token: str, repo: str, client: httpx.Client | None = None) -> None:
        self.repo = repo
        self.http = client or httpx.Client(base_url=api_base(), timeout=30.0)
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "posturanet",
        }

    def _req(
        self,
        method: str,
        path: str,
        *,
        need: str = "contents:write and pull-requests:write",
        **kw: Any,
    ) -> httpx.Response:
        try:
            resp = self.http.request(method, path, headers=self.headers, **kw)
        except httpx.HTTPError as exc:
            raise StageStop("deliver", f"GitHub request failed: {exc.__class__.__name__}") from exc
        if resp.status_code in (401, 403):
            raise StageStop(
                "deliver",
                f"GitHub refused {method} {path.split('?')[0]} ({resp.status_code})",
                [f"the token needs {need} on this repo"],
            )
        return resp

    def _ok(self, resp: httpx.Response, what: str) -> Any:
        if resp.status_code >= 300:
            raise StageStop("deliver", f"GitHub could not {what} ({resp.status_code})")
        return resp.json() if resp.content else None

    def open_prs(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while True:
            data = self._ok(
                self._req("GET", f"/repos/{self.repo}/pulls?state=open&per_page=100&page={page}"),
                "list pull requests",
            )
            out += data
            if len(data) < 100:
                return out
            page += 1

    def ref_sha(self, branch: str) -> str:
        data = self._ok(
            self._req("GET", f"/repos/{self.repo}/git/ref/heads/{branch}"), f"read {branch}"
        )
        return str(data["object"]["sha"])

    def set_branch(self, branch: str, sha: str, *, exists: bool) -> None:
        if not branch.startswith("posturanet/"):
            raise StageStop("deliver", f"refusing to write to {branch}: not a PosturaNet branch")
        if exists:
            self._ok(
                self._req(
                    "PATCH",
                    f"/repos/{self.repo}/git/refs/heads/{branch}",
                    json={"sha": sha, "force": True},
                ),
                f"reset {branch}",
            )
        else:
            resp = self._req(
                "POST",
                f"/repos/{self.repo}/git/refs",
                json={"ref": f"refs/heads/{branch}", "sha": sha},
            )
            if resp.status_code == 422:  # left over from an earlier run
                self.set_branch(branch, sha, exists=True)
                return
            self._ok(resp, f"create {branch}")

    def get_file(self, path: str, ref: str) -> tuple[str | None, str | None]:
        resp = self._req("GET", f"/repos/{self.repo}/contents/{path}?ref={ref}")
        if resp.status_code == 404:
            return None, None
        data = self._ok(resp, f"read {path}")
        content = base64.b64decode(data["content"]).decode("utf-8")
        return content, str(data["sha"])

    def put_file(self, path: str, branch: str, content: str, message: str) -> None:
        _, sha = self.get_file(path, branch)
        payload: dict[str, Any] = {
            "message": message,
            "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "branch": branch,
        }
        if sha:
            payload["sha"] = sha
        self._ok(
            self._req("PUT", f"/repos/{self.repo}/contents/{path}", json=payload), f"write {path}"
        )

    def delete_file(self, path: str, branch: str, message: str) -> None:
        _, sha = self.get_file(path, branch)
        if sha is None:
            return
        self._ok(
            self._req(
                "DELETE",
                f"/repos/{self.repo}/contents/{path}",
                json={"message": message, "sha": sha, "branch": branch},
            ),
            f"delete {path}",
        )

    def get_pr(self, number: int) -> dict[str, Any]:
        data: dict[str, Any] = self._ok(
            self._req("GET", f"/repos/{self.repo}/pulls/{number}", need="pull-requests:read"),
            f"read pull request #{number}",
        )
        return data

    def pr_files(self, number: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while True:
            data = self._ok(
                self._req(
                    "GET",
                    f"/repos/{self.repo}/pulls/{number}/files?per_page=100&page={page}",
                    need="pull-requests:read",
                ),
                f"list files of #{number}",
            )
            out += data
            if len(data) < 100:
                return out
            page += 1

    def first_parent(self, sha: str) -> str:
        data = self._ok(
            self._req("GET", f"/repos/{self.repo}/commits/{sha}", need="contents:read"),
            f"read commit {sha[:8]}",
        )
        return str(data["parents"][0]["sha"])

    def create_pr(
        self, title: str, body: str, head: str, base: str, *, draft: bool = False
    ) -> dict[str, Any]:
        payload = {"title": title, "body": body, "head": head, "base": base}
        path = f"/repos/{self.repo}/pulls"
        resp = self._req("POST", path, json={**payload, "draft": True} if draft else payload)
        if draft and resp.status_code == 422:  # private repos on some plans have no drafts
            resp = self._req("POST", path, json=payload)
        data: dict[str, Any] = self._ok(resp, "open the pull request")
        return data

    def update_pr(self, number: int, title: str, body: str, *, draft: bool = False) -> None:
        # shortcut: REST can't change an open PR's draft state; the contract check still stops it
        self._ok(
            self._req(
                "PATCH", f"/repos/{self.repo}/pulls/{number}", json={"title": title, "body": body}
            ),
            "update the pull request",
        )

    def create_check_run(self, payload: dict[str, Any]) -> dict[str, Any]:
        data: dict[str, Any] = self._ok(
            self._req("POST", f"/repos/{self.repo}/check-runs", need="checks:write", json=payload),
            "publish the check run",
        )
        return data

    def upsert_comment(self, number: int, marker: str, body: str, *, create: bool) -> str | None:
        """Edit the PR comment starting with `marker`, or post one if `create`. Returns its URL."""
        path = f"/repos/{self.repo}/issues/{number}/comments"
        mine: dict[str, Any] | None = None
        page = 1
        while mine is None:
            data = self._ok(
                self._req("GET", f"{path}?per_page=100&page={page}", need="pull-requests:write"),
                f"list comments on #{number}",
            )
            mine = next((c for c in data if str(c.get("body", "")).startswith(marker)), None)
            if len(data) < 100:
                break
            page += 1
        if mine is not None:
            resp = self._req(
                "PATCH",
                f"/repos/{self.repo}/issues/comments/{mine['id']}",
                need="pull-requests:write",
                json={"body": body},
            )
        elif create:
            resp = self._req("POST", path, need="pull-requests:write", json={"body": body})
        else:
            return None
        return str(self._ok(resp, "comment on the pull request").get("html_url", ""))

    def upsert_issue(
        self,
        marker: str,
        title: str,
        body: str,
        labels: list[str],
        *,
        create: bool,
        close: bool = False,
    ) -> str | None:
        """Edit the open `posturanet` issue whose body starts with `marker` (closing it if
        `close`), or open one if `create`. Returns its URL, or None if nothing was written."""
        need = "issues:write"
        mine: dict[str, Any] | None = None
        page = 1
        while mine is None:
            data = self._ok(
                self._req(
                    "GET",
                    f"/repos/{self.repo}/issues?state=open&labels=posturanet&per_page=100"
                    f"&page={page}",
                    need=need,
                ),
                "list issues",
            )
            mine = next(
                (
                    i
                    for i in data
                    if "pull_request" not in i and str(i.get("body", "")).startswith(marker)
                ),
                None,
            )
            if len(data) < 100:
                break
            page += 1
        if mine is not None:
            update: dict[str, Any] = {"title": title, "body": body}
            if close:
                update["state"] = "closed"
            resp = self._req(
                "PATCH", f"/repos/{self.repo}/issues/{mine['number']}", need=need, json=update
            )
        elif create and not close:
            resp = self._req(
                "POST",
                f"/repos/{self.repo}/issues",
                need=need,
                json={"title": title, "body": body, "labels": labels},
            )
        else:
            return None
        return str(self._ok(resp, "write the issue").get("html_url", ""))

    def add_labels(self, number: int, labels: list[str]) -> None:
        self._ok(
            self._req(
                "POST", f"/repos/{self.repo}/issues/{number}/labels", json={"labels": labels}
            ),
            "label the pull request",
        )


def _norm(text: str | None) -> str | None:
    return None if text is None else text.replace("\r\n", "\n")


def branch_name(p: Proposal) -> str:
    short = pr_body.short_name(p).replace("_", "-").lower()
    return f"posturanet/{p.finding.fix_type.value}/{short}-{p.idempotency_key[:8]}"


def deliver(
    gh: GitHub | GitLab,
    p: Proposal,
    *,
    base: str,
    labels: list[str],
    max_open: int,
    local_originals: dict[str, str | None],
    run_id: str,
) -> Delivery:
    message = f"fix(security): {p.finding.control_id} {p.location.address} [posturanet]"
    writes = [(fc.path, fc.new_content, message) for fc in p.diff.files]
    if p.contract_text is not None:
        writes.append((p.contract_file, p.contract_text, f"docs(contract): {p.location.address}"))
    return push_pr(
        gh,
        PullRequest(
            finding_id=p.finding.finding_id,
            issue=p.issue,
            key=p.idempotency_key,
            branch=branch_name(p),
            title=pr_body.title(p),
            body=pr_body.body(p, run_id=run_id),
            labels=pr_body.labels(p, labels),
            writes=writes,
            draft=p.draft,
        ),
        base=base,
        max_open=max_open,
        local_originals=local_originals,
    )


@dataclass
class PullRequest:
    """Everything a fix PR needs, independent of the fix type."""

    finding_id: str
    key: str  # idempotency key (FR-28)
    branch: str  # used only when no PR exists for this finding yet
    title: str
    body: str  # must contain idempotency.markers(key, finding_id)
    labels: list[str]
    writes: list[tuple[str, str, str]]  # (path, content, commit message)
    deletes: list[tuple[str, str]] = field(default_factory=list)  # (path, commit message)
    issue: str = ""  # idempotency.issue(); empty for PRs that aren't per-finding (revert)
    draft: bool = False  # a person must decide something before this is ready to merge


def push_pr(
    gh: GitHub | GitLab,
    pr_in: PullRequest,
    *,
    base: str,
    max_open: int,
    local_originals: dict[str, str | None],
) -> Delivery:
    prs = gh.open_prs()
    ours = [
        pr for pr in prs if any(lbl.get("name") == "posturanet" for lbl in pr.get("labels", []))
    ]
    # One PR per issue across scanners; finding_id still matches PRs opened before 0.3.1.
    tags = {finding_tag(pr_in.issue or pr_in.finding_id), finding_tag(pr_in.finding_id)}
    existing = next((pr for pr in prs if finding_in(pr.get("body")) in tags), None)

    if existing is not None and key_in(existing.get("body")) == pr_in.key:
        return Delivery(
            existing["html_url"], int(existing["number"]), "unchanged", existing["head"]["ref"]
        )
    if existing is None and len(ours) >= max_open:
        raise StageStop(
            "deliver",
            f"{len(ours)} PosturaNet PRs are already open (limit {max_open})",
            ["merge or close open PosturaNet PRs, or raise delivery.max_open_prs"],
        )

    # The PR must change only what we validated: the base must match the local checkout.
    for path, local in local_originals.items():
        remote, _ = gh.get_file(path, base)
        if _norm(remote) != _norm(local):
            raise StageStop(
                "deliver",
                f"{path} on {base} differs from the local checkout",
                [f"pull the latest {base} and re-run, so the PR is validated on the same code"],
            )

    base_sha = gh.ref_sha(base)
    branch = existing["head"]["ref"] if existing is not None else pr_in.branch
    gh.set_branch(branch, base_sha, exists=existing is not None)

    for path, content, message in pr_in.writes:
        gh.put_file(path, branch, content, message)
    for path, message in pr_in.deletes:
        gh.delete_file(path, branch, message)

    if existing is not None:
        gh.update_pr(int(existing["number"]), pr_in.title, pr_in.body, draft=pr_in.draft)
        gh.add_labels(int(existing["number"]), pr_in.labels)
        return Delivery(existing["html_url"], int(existing["number"]), "updated", branch)
    pr = gh.create_pr(pr_in.title, pr_in.body, branch, base, draft=pr_in.draft)
    gh.add_labels(int(pr["number"]), pr_in.labels)
    return Delivery(pr["html_url"], int(pr["number"]), "opened", branch)
