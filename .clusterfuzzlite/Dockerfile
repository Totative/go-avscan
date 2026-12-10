FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:9dfcd383d10d8491a48d579af13918ef7818cf92cefc22924fe021ec6d14f638
COPY . $SRC/go-avscan
WORKDIR $SRC/go-avscan
COPY .clusterfuzzlite/build.sh $SRC/
