# Install on Kubernetes

Works on any cluster with a default StorageClass (or one you choose). No specific ingress controller, storage or GitOps tool is needed.

## 1. Create the master key

The key encrypts the secrets in the database. You create it once, as a Secret the chart only reads:

```sh
kubectl create namespace opnsdash
openssl rand -base64 32 > key
kubectl -n opnsdash create secret generic opnsdash-key --from-file=key=./key
```

Store `key` somewhere safe, apart from the database backups, then delete the local file. **If you lose it, the secrets in the database cannot be recovered.**

## 2. Install

From a copy of this repository:

```sh
helm install opnsdash ./charts/novya-opnsdash --namespace opnsdash
```

With an Ingress for the web interface, in `my-values.yaml`:

```yaml
ingress:
  enabled: true
  className: nginx            # or traefik, haproxy, ...
  host: opnsdash.example.internal
  tlsSecret: opnsdash-tls     # a kubernetes.io/tls Secret
```

```sh
helm upgrade --install opnsdash ./charts/novya-opnsdash --namespace opnsdash -f my-values.yaml
```

The interface needs HTTPS and must stay on your management network or VPN: restrict the source addresses in your ingress controller. All options are in [`values.yaml`](../charts/novya-opnsdash/values.yaml).

## 3. Create the first user

```sh
kubectl -n opnsdash rollout status deploy/opnsdash
kubectl -n opnsdash exec deploy/opnsdash -- /usr/local/bin/opnsdash user create alice
```

It prints a temporary password. Without an Ingress, open the interface with:

```sh
kubectl -n opnsdash port-forward svc/opnsdash 8080:80
```

and go to `http://localhost:8080`.

## Without Helm

[`deploy/kubernetes/opnsdash.yaml`](../deploy/kubernetes/opnsdash.yaml) holds the same Deployment, Service and PersistentVolumeClaim. After step 1:

```sh
kubectl -n opnsdash apply -f deploy/kubernetes/opnsdash.yaml
```

Add your own Ingress for the `opnsdash` Service, port `http`.

## Direct connection: Source Networks

With *Direct*, the guided registration asks for the address the dashboard uses to reach the firewall. From a cluster it is usually the **node's** address, or your egress gateway's. If pods can move, list all the nodes the pod can run on, or pin it with `nodeSelector`.

## Tunnel (experimental on Kubernetes)

```yaml
tunnel:
  enabled: true
  endpoint: dash.example.com:51820   # public host:port the firewalls connect to
  service:
    type: LoadBalancer               # or NodePort
  links:
    host: dash.example.com           # public, with a publicly trusted certificate
    ingress:
      className: nginx
      tlsSecret: dash-tls
```

- The Ingress for the links routes only `/r/`, to a Service of its own. The web interface is never on that host; the chart refuses the same host for both.
- The load balancer must support UDP. Replies must leave from the same public address and port, or tunnels take longer to come back after a restart.
- A link's token is a secret until it is used: turn off access logs for that host if you can.
- Do not use `hostNetwork`.

## Backup

The image has no shell. Copy the database with a temporary pod that mounts the same volume:

```sh
kubectl -n opnsdash scale deploy/opnsdash --replicas=0
kubectl -n opnsdash wait --for=delete pod -l app.kubernetes.io/name=opnsdash --timeout=60s
kubectl -n opnsdash run backup --image=alpine:3.22 --restart=Never --overrides='
{"spec":{"securityContext":{"runAsUser":65532,"runAsGroup":65532,"fsGroup":65532},
 "containers":[{"name":"backup","image":"alpine:3.22","command":["sleep","3600"],
   "volumeMounts":[{"name":"data","mountPath":"/data"}]}],
 "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"opnsdash-data"}}]}}'
kubectl -n opnsdash wait --for=condition=Ready pod/backup --timeout=60s
kubectl -n opnsdash exec backup -- tar cf - -C /data . > opnsdash-backup.tar
kubectl -n opnsdash delete pod backup
kubectl -n opnsdash scale deploy/opnsdash --replicas=1
```

If your storage supports volume snapshots, a snapshot works too.

To restore, use the same pod and replace the `exec` line with:

```sh
kubectl -n opnsdash exec -i backup -- sh -c 'rm -f /data/opnsdash.db*; tar xf - -C /data' < opnsdash-backup.tar
```

## Upgrade and uninstall

- `helm upgrade` stops the pod before starting the new one: a few seconds of downtime. Back up first.
- `helm uninstall` keeps the volume (`persistence.keep`). Delete the claim yourself to remove the data.

## Limits

- One replica only: SQLite and a single poller. The volume must not be shared network storage without reliable file locking (avoid NFS).
