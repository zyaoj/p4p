# p4p

Reproduce a P4 forwarding decision with actual packets. Start with [the three-frame Ethernet lab](labs/01-ethernet/README.md) or its [Chinese walkthrough](posts/01-ethernet-replay.zh.md).

```sh
./p4lab doctor
./p4lab test 01-ethernet
```

Docker supplies p4c and the BMv2 software switch. The test compares every output port with its expected frames and saves the input, output, and switch trace under `build/`.
