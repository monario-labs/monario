# Monario website

Build the static site from the repository root:

```sh
node website/build.mjs target/monario-site
```

Deploy the generated directory through the existing Monario Website service in
Coolify. The service's bind mount uses the generated HTML, assets and Nginx
configuration. Keep the website source and deployment files outside the public
URL allowlist. If the Nginx configuration changes, restart the service so the
container loads it.

English keeps the homepage at `/`. The other languages have lowercase
language paths, including `/zh-cn/` and `/pt-br/`. Each page uses the common
template in `index.html` and localized copy in `messages.mjs`. The generator
writes fully translated HTML, canonical URLs, alternate language links and a
shared sitemap. Update the source copy and rebuild all pages together.
