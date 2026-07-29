FROM python:3.13-slim

# The runner is baked in. User code arrives over stdin at run time, so the
# container needs no bind mounts and nothing is ever written to a host path.
COPY runner.py /runner.py

# / is mounted read-only at run time; /tmp is a size-capped tmpfs.
ENV HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /tmp

# nobody:nogroup. Also enforced by --user at run time; set here as a backstop
# in case someone launches the image without the full flag set.
USER 65534:65534

# -I isolated mode: ignores PYTHONPATH/PYTHONHOME and user site-packages,
#    so the environment can't be used to inject code before ours runs.
# -u unbuffered: results are not lost if the container is killed mid-write.
ENTRYPOINT ["python", "-I", "-u", "/runner.py"]
