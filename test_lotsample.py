import copy
import itertools as it
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from fractions import Fraction as F
from hashlib import sha256
from pathlib import Path
import lotsample as ls


def items(n=8):
    return [{"unit_id":f"U{i:04}","sha256":sha256(str(i).encode()).hexdigest()} for i in range(n)]


class HypergeomTests(unittest.TestCase):
    def test_exhaustive_subsets_and_coverage(self):
        cdf_checks=coverage_checks=0
        alpha=F(1,20)
        for N in range(1,10):
            for D in range(N+1):
                for n in range(1,N+1):
                    samples=list(it.combinations(range(N),n))
                    hist=Counter(sum(i<D for i in s) for s in samples)
                    for c in range(-1,n+1):
                        expected=F(sum(v for k,v in hist.items() if k<=c),len(samples))
                        self.assertEqual(ls.cdf(N,D,n,c),expected)
                        cdf_checks+=1
                    not_covered=sum(v for x,v in hist.items() if ls.upper_bound(N,n,x,alpha)<D)
                    self.assertLessEqual(F(not_covered,len(samples)),alpha)
                    coverage_checks+=1
        self.assertEqual((cdf_checks,coverage_checks),(1980,330))

    def test_level_inversion(self):
        for N in range(1,10):
            for n in range(1,N+1):
                for x in range(n+1):
                    for a in (F(1,20),F(1,5)):
                        expected=max(D for D in range(N+1) if ls.cdf(N,D,n,x)>a)
                        self.assertEqual(ls.upper_bound(N,n,x,a),expected)

    def test_plan_size_minimum(self):
        for N in range(1,12):
            for D in range(N+1):
                for c in range(N+1):
                    a=F(1,5)
                    feasible=[n for n in range(c+1,N+1) if ls.cdf(N,D,n,c)<=a]
                    self.assertEqual(ls.minimum_n(N,D,c,a),min(feasible,default=None))
        self.assertEqual([ls.minimum_n(4000,D,0,F(1,20)) for D in (400,200,80,40)],
                         [29,58,146,288])

    def test_census_and_undefined(self):
        self.assertEqual(ls.upper_bound(17,17,4,F(1,20)),4)
        self.assertEqual(ls.upper_bound(17,17,0,F(1,20)),0)
        self.assertIsNone(ls.minimum_n(10,1,1,F(1,20)))


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.rows=items()
        self.plan=ls.freeze(self.rows,"lot001","a"*64,4,1,"0.05","reject")
        self.commitment=self.plan["plan_sha256"]
        self.seed="12"*32
        self.sample=ls.draw(self.plan,self.commitment,self.seed)

    def observations(self,status):
        return {"draw_sha256":self.sample["draw_sha256"],"criteria_sha256":"a"*64,
                "observations":[{"unit_id":r["unit_id"],"observed_sha256":r["sha256"],"status":status}
                                for r in self.sample["draw"]["sample"]]}

    def assess(self,results):
        return ls.assess(self.plan,self.commitment,self.seed,self.sample,results)

    def test_roster_canonical_and_duplicate(self):
        self.assertEqual(self.plan,ls.freeze(self.rows[::-1],"lot001","a"*64,4,1,"1/20","reject"))
        rows=self.rows+[self.rows[0]]
        with self.assertRaises(ValueError):
            ls.freeze(rows,"lot001","a"*64,4,1,"1/20","allow")
        rows=self.rows+[{"unit_id":"different","sha256":self.rows[0]["sha256"]}]
        with self.assertRaises(ValueError):
            ls.freeze(rows,"lot001","a"*64,4,1,"1/20","reject")
        allow=ls.freeze(rows,"lot001","a"*64,4,1,"1/20","allow")
        self.assertEqual(allow["population_size"],9)
        self.assertEqual(list(allow["duplicate_payload_groups"].values()),[["U0000","different"]])

    def test_draw_tampering_and_external_seed(self):
        self.assertEqual(len({r["unit_id"] for r in self.sample["draw"]["sample"]}),4)
        self.assertEqual(ls.draw(self.plan,self.commitment,self.seed),self.sample)
        x=copy.deepcopy(self.plan);x["plan"]["criteria_sha256"]="b"*64
        with self.assertRaises(ValueError): ls.draw(x,self.commitment,self.seed)
        x=copy.deepcopy(self.sample);x["draw"]["sample"].reverse()
        x["draw_sha256"]=ls.digest(x["draw"])
        with self.assertRaises(ValueError): ls.assess(self.plan,self.commitment,self.seed,x,self.observations("pass"))
        with self.assertRaises(ValueError): ls.assess(self.plan,self.commitment,"34"*32,self.sample,self.observations("pass"))

    def test_observation_identity_and_unknown(self):
        r=self.observations("pass");self.assertEqual(self.assess(r)["decision"],"accept")
        r["observations"][0]["status"]="unknown"
        x=self.assess(r);self.assertEqual(x["decision"],"indeterminate");self.assertIsNone(x["upper_defective_count"])
        r["observations"].pop();self.assertEqual(len(self.assess(r)["unresolved_ids"]),2)
        for mutation in ("sha","duplicate","offsample","criteria","draw"):
            r=self.observations("pass")
            if mutation=="sha":r["observations"][0]["observed_sha256"]="b"*64
            elif mutation=="duplicate":r["observations"].append(r["observations"][0])
            elif mutation=="offsample":r["observations"][0]["unit_id"]="outside"
            elif mutation=="criteria":r["criteria_sha256"]="b"*64
            else:r["draw_sha256"]="b"*64
            with self.assertRaises(ValueError,msg=mutation):self.assess(r)

    def test_commercial_rule_separate_from_bound(self):
        r=self.observations("pass")
        r["observations"][0]["status"]="fail"
        x=self.assess(r);self.assertEqual(x["decision"],"accept")
        self.assertEqual(x["upper_defective_count"],ls.upper_bound(8,4,1,F(1,20)))
        r["observations"][1]["status"]="fail"
        self.assertEqual(self.assess(r)["decision"],"reject")

    def test_strict_input_and_census(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"dup.json";p.write_text('{"a":1,"a":2}')
            with self.assertRaises(ValueError):ls.read_json(p)
            p.write_text('{"a":NaN}')
            with self.assertRaises(ValueError):ls.read_json(p)
        p=ls.freeze(self.rows,"lot002","a"*64,8,0,"0.05","reject")
        s=ls.draw(p,p["plan_sha256"],self.seed)
        self.assertEqual(set(r["unit_id"] for r in s["draw"]["sample"]),set(r["unit_id"] for r in self.rows))


class CliTests(unittest.TestCase):
    def test_example_and_exit_statuses(self):
        root=Path(__file__).resolve().parent
        plan=json.loads((root/"example-plan.json").read_text())
        sample=json.loads((root/"example-draw.json").read_text())
        commit=plan["plan_sha256"]; seed=sample["draw"]["seed"]
        def run(*args):
            return subprocess.run([sys.executable,"-B",str(root/"lotsample.py"),*map(str,args)],
                                  cwd=root,text=True,capture_output=True)
        result=run("freeze","roster.csv","--lot-id","synthetic-v1","--criteria","criteria.txt",
                   "--sample-size",4,"--max-defects",0)
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout),plan)
        result=run("draw","example-plan.json","--commitment",commit,"--seed",seed)
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout),sample)
        base=["assess","example-plan.json","--commitment",commit,"--seed",seed,"example-draw.json"]
        result=run(*base,"example-results.json")
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout),json.loads((root/"example-assessment.json").read_text()))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"results.json"
            r=json.loads((root/"example-results.json").read_text())
            r["observations"][0]["status"]="fail";p.write_text(json.dumps(r))
            self.assertEqual(run(*base,p).returncode,1)
            r["observations"].pop();p.write_text(json.dumps(r))
            x=run(*base,p)
            self.assertEqual(x.returncode,2)
            self.assertEqual(json.loads(x.stdout)["decision"],"indeterminate")
            r["observations"][0]["observed_sha256"]="0"*64;p.write_text(json.dumps(r))
            self.assertEqual(run(*base,p).returncode,2)


if __name__=="__main__":
    unittest.main()
