from labcase import Case


def frame(dst, label):
    return (bytes.fromhex(dst + '02000000001088b5') + label).ljust(60, b'\0')


hit = frame('020000000001', b'P4 hit')
miss = frame('020000000002', b'P4 miss')
short = hit[:10]
inputs = {0: [miss, short, hit]}
CASES = [
    Case('one-rule', 'one-rule.txt', inputs, {1: [hit]}),
    Case('two-rules', 'two-rules.txt', inputs, {1: [miss, hit]}),
]
