# Administration

## Signing in

Signing in takes a password and a code from an authenticator app: the second cannot be turned off. At
the first sign-in you replace the temporary password with your own, of at least 12 characters, and scan
the code with the app.

- A session ends after 12 hours, or after an hour without activity.
- After 5 wrong attempts the account is blocked for 15 minutes.

These values are not configurable.

## Users

**Settings**, **Users** adds and removes them. All users have the same permissions: whoever signs in can
register and remove firewalls and add users.

- **Add** shows a temporary password, once. Hand it over in person.
- **Reset TOTP** is for a lost phone: it closes that user's sessions, and they set up the code again at the
  next sign-in.
- You cannot reset or remove yourself: another user does it, or whoever runs the dashboard, from the
  [command line](../configuration.md#commands).

## Sites

**Settings**, **Sites** groups the firewalls, on one level: usually a site is a customer or a location. It
can be renamed at any time, and deleted only when it has no firewalls: first move them, from their pages, or
remove them.

## The audit log

**Audit log** says who did what: sign-ins, also those that failed, blocked accounts, users, sites,
thresholds, registrations, approved fingerprints, changed credentials and removals. Nobody can change or delete its
entries, and they are kept for as long as the database is. What is done from the command line appears as
**Command line**.
