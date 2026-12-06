FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:162c1abb9cd23dfb408f5756519a6d120f8f109b44f468343976dc1508fcc5ad
COPY . $SRC/go-avscan
WORKDIR $SRC/go-avscan
COPY .clusterfuzzlite/build.sh $SRC/
