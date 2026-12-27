# Build from the extracted Linux x86_64 server bundle with docker build -t rustdeskrev/server:1.1.16-beta7-mp5.1 .
FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251
RUN install -d -o 10001 -g 10001 -m 0700 /state /public /relay
COPY bin/hbbs bin/hbbr bin/rustdesk-utils /usr/local/bin/
COPY launch.sh /usr/local/bin/rdmp
RUN chmod 0555 /usr/local/bin/hbbs /usr/local/bin/hbbr /usr/local/bin/rustdesk-utils /usr/local/bin/rdmp
USER 10001:10001
WORKDIR /state
ENTRYPOINT ["/usr/local/bin/rdmp"]
CMD ["hbbs"]
