#!/bin/bash -eu
# Runtime dependencies, pinned by version and hash.
pip3 install --require-hashes -r .clusterfuzzlite/requirements.txt

# Seed corpora from the synthetic test fixtures.
python3 -m zipfile -c "$OUT/fuzz_ingest_seed_corpus.zip" tests/fixtures/findings/*.json
python3 -m zipfile -c "$OUT/fuzz_hcl_seed_corpus.zip" $(find tests/fixtures -name '*.tf')

# PyInstaller misses z3's versioned library (libz3.so.5.5), so add its folder by hand.
z3_lib=$(python3 -c 'import importlib.util as u; print(u.find_spec("z3").submodule_search_locations[0])')/lib

# Bundle every fuzz target with the package and the JSON tables it loads at import time.
for fuzzer in $(find "$SRC/posturanet/fuzz" -name 'fuzz_*.py'); do
  compile_python_fuzzer "$fuzzer" --paths "$SRC/posturanet/src" \
    --add-data "src/posturanet/ingest/controls.json:posturanet/ingest" \
    --add-data "src/posturanet/ingest/iac_checks.json:posturanet/ingest" \
    --add-data "src/posturanet/ingest/prowler_checks.json:posturanet/ingest" \
    --add-data "src/posturanet/configfix/catalog.json:posturanet/configfix" \
    --add-data "src/posturanet/runbooks.json:posturanet" \
    --add-data "$z3_lib:z3/lib"
done
