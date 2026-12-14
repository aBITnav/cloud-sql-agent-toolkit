# Multi-stage distroless image for hosting `cloud-sql-mcp` on Google Cloud Run or GKE.
# Produces a ~15 MB non-root image with zero shell, zero OpenSSL, and zero cloud-sql-proxy sidecar.
#
# Build:
#   docker build -t cloud-sql-mcp .
#
# Deploy to Cloud Run:
#   gcloud run deploy cloud-sql-mcp \
#     --image gcr.io/$PROJECT/cloud-sql-mcp \
#     --service-account agent-reader@$PROJECT.iam.gserviceaccount.com \
#     --set-env-vars CLOUDSQL_INSTANCE=$PROJECT:us-central1:prod-pg,CLOUDSQL_USER=agent-reader@$PROJECT.iam,CLOUDSQL_DB=orders,CLOUDSQL_IAM=true,CLOUDSQL_IP_TYPE=private,MCP_TRANSPORT=http,MCP_BIND=0.0.0.0:8080

FROM rust:1.85-slim AS builder
WORKDIR /src

# Cache workspace manifests first
COPY Cargo.toml ./
COPY crates/cloud-sql-connector/Cargo.toml crates/cloud-sql-connector/Cargo.toml
COPY crates/cloud-sql-tokio-postgres/Cargo.toml crates/cloud-sql-tokio-postgres/Cargo.toml
COPY crates/cloud-sql-sqlx/Cargo.toml crates/cloud-sql-sqlx/Cargo.toml
COPY crates/cloud-sql-sea-orm/Cargo.toml crates/cloud-sql-sea-orm/Cargo.toml
COPY crates/cloud-sql-guard/Cargo.toml crates/cloud-sql-guard/Cargo.toml
COPY crates/cloud-sql-mcp/Cargo.toml crates/cloud-sql-mcp/Cargo.toml
COPY crates/cargo-cloud-sql/Cargo.toml crates/cargo-cloud-sql/Cargo.toml

COPY crates crates
RUN cargo build --release --bin cloud-sql-mcp \
    && strip /src/target/release/cloud-sql-mcp

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/cloud-sql-mcp /usr/local/bin/cloud-sql-mcp

ENV MCP_TRANSPORT=http
ENV MCP_BIND=0.0.0.0:8080
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/cloud-sql-mcp"]
