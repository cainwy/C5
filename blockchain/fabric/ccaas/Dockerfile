# Source-free runtime. network/up.sh creates a private, three-file context.
FROM debian:bookworm-slim
WORKDIR /opt/chaincode
COPY cc ./cc
COPY vk.bin manifest.json ./artifacts/c5_l1_507/
ENTRYPOINT ["/opt/chaincode/cc"]
