## Summary

-

## Checks

- [ ] New or changed checks live under `packages/cli/src/checks/<id>/` and/or `skills/<id>.yaml`, with metadata, detector, and fix/rollback templates labelled suggested/unreviewed
- [ ] Vulnerable **and** safe fixtures (fake keys only: `sk_test_FAKE...`, `FAKESIGNATURE`)
- [ ] Tests fail closed on the vulnerable fixture and stay quiet on the safe fixture
- [ ] Reports still never claim an app is "secure" or "safe"
- [ ] No real secrets, connection strings, or customer data in the diff
- [ ] `npm test`, `npm run lint`, `npm run typecheck`, and `npm run build` pass

## Active / live-db

- [ ] N/A, or probes are read-only and refuse without ownership proof (`--db` match or `/.well-known/ondelan-scan.txt`)
