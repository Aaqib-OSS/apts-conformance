Added

- The documentation is published as a site on GitHub Pages. `book.toml` and `docs/SUMMARY.md` define an mdBook, `scripts/docs.sh build` runs the mdBook 0.5.4 pinned by version and SHA-256, and `.github/workflows/docs.yml` builds and checks the site on every pull request that touches the docs and deploys it from `main`. `scripts/check_docs_links.py` checks every relative link of the Markdown files and of the built pages. Eighteen links from `docs/` to files outside the folder are now absolute repository URLs, and the script requires their targets to exist. Closes #235.
