# PostgreSQL 18: a child bind misses the declared parent volume

PostgreSQL 18 changed the official image's storage layout. Its
[image documentation](https://github.com/docker-library/docs/blob/master/postgres/README.md#pgdata)
and [Dockerfile](https://github.com/docker-library/postgres/blob/5f4fd2610c1a678ef1bc7ec2962e39f32d895387/18/bookworm/Dockerfile)
define `PGDATA=/var/lib/postgresql/18/docker` and `VOLUME /var/lib/postgresql`.

This storage configuration keeps the older `/data` child path:

```yaml
services:
  db:
    image: postgres:18.7-bookworm@sha256:d010eedf02d9fddccef1645e12d6ea4154b2b412606e130bc2149740613fcbc0
    volumes:
      - ./pgdata:/var/lib/postgresql/data
```

Volhint warns about the uncovered image volume at `/var/lib/postgresql`. The
bind at `/var/lib/postgresql/data` does not cover that parent or the default
`18/docker` data directory. Docker supplies a separate anonymous parent volume;
default database writes therefore do not reach `./pgdata`.

For a fresh PostgreSQL 18 deployment, mount the declared parent instead:

```yaml
    volumes:
      - ./pgdata:/var/lib/postgresql
```

These are storage excerpts; keep your authentication settings. Before changing
an existing deployment, back up the database and plan its migration. Changing a
mount does not move existing data or upgrade an older database.

The pinned reference above was checked through read-only registry manifest and
configuration requests. Its Linux amd64 manifest is
`sha256:6cac465fdb2d06f43c6ea5460c735aeab0040349dde4999a13b5f50ac48cf774`;
the configuration declares `/var/lib/postgresql` and the `PGDATA` value above.
This verifies image metadata, not database startup, writes, or migration. No
image layers were pulled and no PostgreSQL container was started for this example.
