# Base image pinned by digest (same as agent-flight-recorder); Dependabot proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:21f6fab17ace4dc76e1c56de91ee95d3d03da021df94b41056ba036f6c6f55e9
COPY . $SRC/posturanet
WORKDIR $SRC/posturanet
COPY .clusterfuzzlite/build.sh $SRC/
