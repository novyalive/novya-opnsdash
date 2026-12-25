# ADR 0003: a single binary with Rust, SQLite and the embedded interface

One Rust binary (axum, tokio, reqwest) holds the poller, the API, the storage and the SvelteKit interface compiled to static files. All data, including metrics with rollups and retention, is in one SQLite file.

For tens or hundreds of firewalls the load is small, and one binary with one file is easier to secure, upgrade and back up than a stack with a database and a time-series store. The price is a single instance, with no high availability.
