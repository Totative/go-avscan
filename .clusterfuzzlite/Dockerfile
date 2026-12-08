FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:06dccdf0bf5ee50949093d97d33ccb3244b5163dfee7d4a785fbe9b53d8ebc8e
COPY . $SRC/go-avscan
WORKDIR $SRC/go-avscan
COPY .clusterfuzzlite/build.sh $SRC/
