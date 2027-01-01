FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:160198a379a19e970abe36aeb40e3311ef81377c134398a8cc93aef17d72c91b
COPY . $SRC/go-avscan
WORKDIR $SRC/go-avscan
COPY .clusterfuzzlite/build.sh $SRC/
