# DevGuard Central VEX Exchange

Central exchange server for sharing VEX rules between independently operated DevGuard instances.

Instances submit their VEX rules (CVE, path pattern, assessment) in signed requests. The server performs a trust-weighted voting with each instance counting as one voter and provides the winning rules to all instances.
