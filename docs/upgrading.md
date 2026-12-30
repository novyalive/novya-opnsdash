# Upgrading

What changes with each version, from 0.1.0 on. The steps are in each installation's page:
[Docker or Podman](docker.md#upgrade), [Kubernetes](kubernetes.md#upgrade-and-uninstall).

Back up the database before every upgrade, and keep the master key apart. A version migrates the
database as it starts, and the one before may not run on it: going back then means restoring the backup.

## 0.1.0

The first version: there is nothing to upgrade from.
