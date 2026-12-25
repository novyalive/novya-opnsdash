# HTTPS reverse proxy

The interface speaks plain HTTP on port 8080. Put it behind an HTTPS reverse proxy reachable only from your management network or VPN. The session cookie is `Secure`: without HTTPS the browser does not send it back and signing in does not work, except on `localhost`.

The proxy must forward everything to `127.0.0.1:8080`, must not cache `/api`, and must leave the service's security headers alone. No WebSockets are used.

## Caddy

```caddyfile
opnsdash.example.internal {
	# Certificate from your internal CA. With a public name, remove this line.
	tls /etc/caddy/certs/opnsdash.pem /etc/caddy/certs/opnsdash.key

	# Management network and VPN only.
	@outside not remote_ip 10.0.0.0/24 10.8.0.0/24
	respond @outside 403

	header Strict-Transport-Security "max-age=31536000"
	reverse_proxy 127.0.0.1:8080
}
```

## nginx

```nginx
server {
    listen 443 ssl;
    server_name opnsdash.example.internal;

    ssl_certificate     /etc/nginx/certs/opnsdash.pem;
    ssl_certificate_key /etc/nginx/certs/opnsdash.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Management network and VPN only.
    allow 10.0.0.0/24;
    allow 10.8.0.0/24;
    deny  all;

    add_header Strict-Transport-Security "max-age=31536000" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
    }
}

server {
    listen 80;
    server_name opnsdash.example.internal;
    return 301 https://$host$request_uri;
}
```

## Registration links

Only with the Tunnel. Firewalls download the script from `OPNSDASH_TUNNEL_LINK`, a host reachable from the internet and **different** from the interface's:

- a certificate from a public CA: the firewall refuses others, and the script cannot skip the check;
- only the path `/r/`, to `127.0.0.1:8081`; everything else is 404;
- no access log for `/r/`: the token is in the URL and is a secret until it is used;
- a timeout on reading requests: the links port has none of its own.

The tunnel's UDP port does not go through the proxy: publish it as it is.

In a Caddyfile the first block, without a name, holds the global options and goes at the top of the file.

```caddyfile
{
	servers {
		timeouts {
			read_header 10s
			read_body 10s
		}
	}
}

# Without a `log` directive Caddy does not log requests. A proxy error (service down) is still
# logged with its URL.
dash.example.com {
	handle /r/* {
		reverse_proxy 127.0.0.1:8081
	}
	respond 404
}
```

```nginx
server {
    listen 443 ssl;
    server_name dash.example.com;

    ssl_certificate     /etc/nginx/certs/dash.pem;
    ssl_certificate_key /etc/nginx/certs/dash.key;

    client_header_timeout 10s;
    client_body_timeout   10s;
    client_max_body_size  1k;

    location /r/ {
        access_log off;
        # The error log would contain the URL too.
        error_log /dev/null crit;
        proxy_pass http://127.0.0.1:8081;
    }
    location / { return 404; }
}
```

## The address firewalls see

The proxy only concerns browsers and registration links. With *Direct* the container itself talks to the firewalls: the address to put in **Source Networks** during registration is usually the container host's, not the proxy's. With the Tunnel the script sets it.
