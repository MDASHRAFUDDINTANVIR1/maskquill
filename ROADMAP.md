# Roadmap

[README](README.md) · [Contributing](CONTRIBUTING.md)

## Working today

- [x] In-memory TypeScript masking and a runnable example
- [x] Consistent labels for Bangla and ASCII mobile digits
- [x] Regression tests for matching boundaries and label collisions

## Next

- [ ] Add fixtures for spaces and hyphens in phone numbers. Include order codes that must remain unchanged.
- [ ] Return optional match locations for a review screen without returning raw values.
- [ ] Add automatic tests on pull requests and type checks.
- [ ] Build a local preview where users can accept or skip each match.

## Explore after validation

Publish a synthetic benchmark with precision and recall per pattern. Evaluate Banglish examples, browser integration, CLI packaging and an npm release against real contributor feedback.
