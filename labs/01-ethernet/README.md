# One MAC, two ways to drop a frame

Predict what happens to a complete frame for an unknown address, the first ten bytes of a frame for a known address, and a complete frame for that known address. The [Chinese walkthrough](../../posts/01-ethernet-replay.zh.md) follows the three frames in the BMv2 trace.

```sh
./p4lab test 01-ethernet
```

Read [the parser and destination table](main.p4), [the initial rule](one-rule.txt), and [the expected frames](cases.py). With one rule, only the third frame exits on port 1. The second case adds [one more destination](two-rules.txt): now the first and third exit in that order. Both cases use the same compiled program. The ten-byte frame never reaches the destination table.

In the printed results directory, `01-ethernet/one-rule/port1_out.pcap` holds the actual forwarded bytes. `switch.log` distinguishes `PacketTooShort` from a table miss. To see the check fail, remove the second rule from `two-rules.txt` and rerun `./p4lab test 01-ethernet two-rules` without changing the expected outputs.
