# Serinus documentation site

Static Hugo site.

```sh
hugo --minify -s site --destination public
hugo --minify -s site --destination public --baseURL https://your.domain/
hugo server -s site
```

Set `--baseURL` at build time to the public URL. The checked-in `baseURL` is a
generic placeholder so the repository does not contain deployment-specific
domains.
