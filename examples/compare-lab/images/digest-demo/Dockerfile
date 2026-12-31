# Built twice with different VARIANT values under one tag, so two clusters run
# different content behind an identical image reference.
FROM busybox:1.37.0
ARG VARIANT
RUN echo "synthetic variant ${VARIANT}" > /variant
