# POX halosaur fonctionne avec Python 3.6 à 3.9
FROM python:3.9-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch halosaur https://github.com/noxrepo/pox.git /opt/pox

WORKDIR /opt/pox
ENV PYTHONUNBUFFERED=1
EXPOSE 6633
ENTRYPOINT ["python3", "pox.py"]
