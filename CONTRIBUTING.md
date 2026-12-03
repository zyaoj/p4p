# Add a packet experiment

Start with one question a packet can answer. Write down the ingress port, input bytes, and expected bytes on each egress port before writing the P4. A port omitted from the expected output must stay silent.

1. Create `labs/NN-topic/` with `main.p4`, `cases.py`, and a short `README.md`. Add a `.txt` file for each set of Thrift commands the lab needs. [The Ethernet lab](labs/01-ethernet/) is the smallest working example.
2. In `cases.py`, define `CASES` with labeled `Case(name, rules, inputs, outputs, ports=2)` records. Use `None` for a case with no rules. The two packet maps contain ordered byte strings by port number. Use synthetic addresses and frames. Build expected frames independently of the program under test.
3. Run `./p4lab test NN-topic`. The runner finds `main.p4` without registration. For multicast file tests, end the input with a normal unicast or drop probe: observing it proves the switch finished enqueuing the earlier replicas. Across input ports, the generated capture timestamps put the lower numbered port first.
4. Make one deliberate error, such as sending a frame to the wrong port. Check that the runner fails for the expected reason, then undo that edit. If a new test needs state across packets, [`03-link-layer/live.py`](labs/03-link-layer/live.py) shows how to keep the switch running and save the observed result.
5. In the lab README, let the reader predict a result, run the command, and inspect one pcap or trace. Record the source of historical behavior and any difference from the original topology or hardware. Link the lab from the root README and add the post under `posts/`.

Run `./p4lab test` before publishing a new edition. If an existing article refers to a release tag, leave that tag in place so its commands keep reproducing the same experiment.
