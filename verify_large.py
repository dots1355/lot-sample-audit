"""Reproduce the larger synthetic draw and independently verify zero-defect thresholds."""
from fractions import Fraction
from hashlib import sha256
from math import prod
from pathlib import Path
import json
import subprocess
import tempfile

from lotsample import freeze, draw, minimum_n, upper_bound


def p_zero(N,D,n):
    if n>N-D: return Fraction(0)
    return prod(Fraction(N-D-i,N-i) for i in range(n))


def main():
    thresholds=[]
    for D,expected in ((400,29),(200,58),(80,146),(40,288)):
        n=minimum_n(4000,D,0,Fraction(1,20))
        assert n==expected
        assert p_zero(4000,D,n-1)>Fraction(1,20)>=p_zero(4000,D,n)
        thresholds.append({"D":D,"n":n,"p_zero_at_n":float(p_zero(4000,D,n)),
                           "p_zero_at_n_minus_one":float(p_zero(4000,D,n-1))})
    U=upper_bound(4000,58,0,Fraction(1,20))
    assert U==199 and p_zero(4000,U,58)>Fraction(1,20)>=p_zero(4000,U+1,58)
    rows=[{"unit_id":f"unit-{i:04}","sha256":sha256(str(i).encode()).hexdigest()} for i in range(4000)]
    plan=freeze(rows,"synthetic-4000","a"*64,58,0,"0.05","reject")
    sample=draw(plan,plan["plan_sha256"],"cd"*32)
    assert sample["draw_sha256"]=="e26e6c29708d0f05e2c1c8c61e4f95879a36e59eefd71f85ff6866c40633d207"
    js=Path(__file__).with_name("verify_draw.mjs").resolve()
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)/"plan.json";s=Path(td)/"draw.json"
        p.write_text(json.dumps(plan));s.write_text(json.dumps(sample))
        independent=json.loads(subprocess.check_output(["node",str(js),str(p),str(s)],text=True))
    assert independent["matched"]==58 and independent["population"]==4000
    assert independent["draw_sha256"]==sample["draw_sha256"]
    print(json.dumps({"synthetic_N":4000,"p_zero_at_10_D_200":float(p_zero(4000,200,10)),
                      "thresholds":thresholds,"upper_count_zero_of_58":U,
                      "independent_draw":independent},indent=2))


if __name__=="__main__":
    main()
