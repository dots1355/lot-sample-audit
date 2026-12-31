"""Freeze a finite lot, reproduce a sample, audit complete binary inspection results."""
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256

from math import comb
from pathlib import Path
import argparse
import csv
import hmac
import json
import re
import sys

SCHEMA = "lot-sample-audit/v1"
HEX = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
STATUSES = {"pass", "fail", "unknown"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def integer(x, lo, hi, name):
    check(type(x) is int and lo <= x <= hi, f"{name} must be integer in [{lo},{hi}]")
    return x


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def hashhex(value, name):
    check(isinstance(value, str) and HEX.fullmatch(value), f"{name}: expected 64 lowercase hex digits")
    return value


def ident(value, name):
    check(isinstance(value, str) and ID.fullmatch(value), f"{name}: invalid opaque ASCII ID")
    return value


def frac(value, name="alpha"):
    check(isinstance(value,str), f"{name}: use a decimal or rational string")
    f = Fraction(value)
    check(0 < f < 1, f"{name}: must be strictly between zero and one")
    return f


def cdf(N, D, n, c):
    """P(X<=c) exactly, X hypergeometric on N units, D defective, n draws."""
    integer(N, 1, 1_000_000, "N")
    integer(D, 0, N, "D")
    integer(n, 0, N, "n")
    integer(c, -1, n, "c")
    lo, hi = max(0, n-(N-D)), min(n,D)
    if c < lo:
        return Fraction(0)
    if c >= hi:
        return Fraction(1)
    term = comb(D,lo)*comb(N-D,n-lo)
    total = term
    for x in range(lo,c):
        # Exact recurrence on integer counts of subsets.
        term = term*(D-x)*(n-x)//((x+1)*(N-D-n+x+1))
        total += term
    return Fraction(total,comb(N,n))


def minimum_n(N, D, c, alpha):
    """Smallest n with P(accept | D defects)<=alpha; None if infeasible."""
    integer(N,1,1_000_000,"N")
    integer(D,0,N,"D")
    integer(c,0,N,"c")
    check(isinstance(alpha,Fraction) and 0<alpha<1,"invalid alpha")
    if D <= c:
        return None
    lo,hi=c+1,N
    while lo<hi:
        mid=(lo+hi)//2
        if cdf(N,D,mid,c)<=alpha:
            hi=mid
        else:
            lo=mid+1
    return lo


def upper_bound(N,n,x,alpha):
    """Largest D not rejected by one-sided lower-tail exact test at alpha."""
    integer(N,1,1_000_000,"N"); integer(n,1,N,"n"); integer(x,0,n,"x")
    check(isinstance(alpha,Fraction) and 0<alpha<1,"invalid alpha")
    lo,hi=x,N
    while lo<hi:
        mid=(lo+hi+1)//2
        if cdf(N,mid,n,x)>alpha:
            lo=mid
        else:
            hi=mid-1
    return lo


def roster_csv(path):
    with Path(path).open(newline="",encoding="utf-8") as f:
        reader=csv.DictReader(f,strict=True)
        check(reader.fieldnames==["unit_id","sha256"],"roster header must be unit_id,sha256")
        rows=list(reader)
    return roster(rows)


def roster(rows):
    check(isinstance(rows,list) and 1<=len(rows)<=1_000_000,"empty or oversized roster")
    seen=set(); result=[]
    for row in rows:
        check(isinstance(row,dict) and set(row)=={"unit_id","sha256"},"bad roster row")
        uid=ident(row["unit_id"],"unit_id")
        check(uid not in seen,"duplicate unit_id: "+uid); seen.add(uid)
        result.append({"unit_id":uid,"sha256":hashhex(row["sha256"],"payload sha256")})
    return sorted(result,key=lambda r:r["unit_id"])


def duplicates(rows):
    groups=defaultdict(list)
    for row in rows:
        groups[row["sha256"]].append(row["unit_id"])
    return {k:v for k,v in sorted(groups.items()) if len(v)>1}


def freeze(rows,lot_id,criteria_sha,n,c,alpha,duplicate_policy):
    rows=roster(rows); N=len(rows)
    ident(lot_id,"lot_id"); hashhex(criteria_sha,"criteria_sha256")
    integer(n,1,N,"sample_size"); integer(c,0,n-1,"max_defects")
    a=frac(alpha)
    dups=duplicates(rows)
    check(duplicate_policy in ("reject","allow"),"duplicate_policy must be reject or allow")
    check(not dups or duplicate_policy=="allow","duplicate payload hashes; resolve or explicitly allow")
    core={"schema":SCHEMA,"lot_id":lot_id,"criteria_sha256":criteria_sha,
          "sample_size":n,"max_defects":c,"alpha":str(a),
          "duplicate_policy":duplicate_policy,"units":rows}
    return {"plan":core,"plan_sha256":digest(core),
            "duplicate_payload_groups":dups,"population_size":N}


def checked_plan(bundle,commitment):
    hashhex(commitment,"expected plan commitment")
    check(isinstance(bundle,dict) and set(bundle)=={"plan","plan_sha256","duplicate_payload_groups","population_size"},
          "invalid plan envelope")
    p=bundle["plan"]
    check(isinstance(p,dict) and set(p)=={"schema","lot_id","criteria_sha256","sample_size",
          "max_defects","alpha","duplicate_policy","units"},"invalid plan schema")
    rebuilt=freeze(p["units"],p["lot_id"],p["criteria_sha256"],p["sample_size"],
                   p["max_defects"],p["alpha"],p["duplicate_policy"])
    check(digest(bundle)==digest(rebuilt) and rebuilt["plan_sha256"]==commitment,
          "plan changed or commitment mismatch")
    return rebuilt["plan"]


def choices(seed,commitment,N,n):
    """Partial Fisher-Yates using HMAC-SHA256 and unbiased rejection of words."""
    hashhex(seed,"seed")
    hashhex(commitment,"plan commitment")
    integer(N,1,1_000_000,"N"); integer(n,1,N,"n")
    key=bytes.fromhex(seed)
    domain=b"lot-sample-audit/v1\0"+bytes.fromhex(commitment)
    counter=0
    pool=list(range(N))
    for i in range(n):
        m=N-i
        limit=(1<<256)-((1<<256)%m)
        while True:
            word=int.from_bytes(hmac.digest(key,domain+counter.to_bytes(16,"big"),"sha256"),"big")
            counter+=1
            if word<limit:
                break
        j=i+word%m
        pool[i],pool[j]=pool[j],pool[i]
        yield pool[i]


def draw(bundle,commitment,seed):
    p=checked_plan(bundle,commitment)
    rows=p["units"]
    core={"schema":SCHEMA,"plan_sha256":commitment,"seed":seed,
          "sample":[rows[i] for i in choices(seed,commitment,len(rows),p["sample_size"])]}
    return {"draw":core,"draw_sha256":digest(core)}


def assess(bundle,commitment,seed,sample,results):
    p=checked_plan(bundle,commitment)
    expected=draw(bundle,commitment,seed)
    check(digest(sample)==digest(expected),"draw differs from committed plan and expected seed")
    check(isinstance(results,dict) and set(results)=={"draw_sha256","criteria_sha256","observations"},
          "invalid results envelope")
    check(results["draw_sha256"]==expected["draw_sha256"] and
          results["criteria_sha256"]==p["criteria_sha256"],"results identity mismatch")
    check(isinstance(results["observations"],list),"observations must be an array")
    selected={r["unit_id"]:r["sha256"] for r in expected["draw"]["sample"]}
    statuses={}
    for row in results["observations"]:
        check(isinstance(row,dict) and set(row)=={"unit_id","observed_sha256","status"},
              "invalid observation")
        uid=ident(row["unit_id"],"unit_id")
        check(uid in selected and uid not in statuses,"off-sample or duplicate observation")
        check(hashhex(row["observed_sha256"],"observed_sha256")==selected[uid],"payload hash mismatch")
        check(isinstance(row["status"],str) and row["status"] in STATUSES,"bad status")
        statuses[uid]=row["status"]
    missing=sorted(selected.keys()-statuses.keys())
    unknown=sorted(k for k,v in statuses.items() if v=="unknown")
    counts=Counter(statuses.values())
    report={"schema":SCHEMA,"plan_sha256":commitment,"draw_sha256":expected["draw_sha256"],
            "results_sha256":digest(results),"population_size":len(p["units"]),
            "sample_size":p["sample_size"],"max_defects":p["max_defects"],"alpha":p["alpha"],
            "passed":counts["pass"],"failed":counts["fail"],"unresolved_ids":missing+unknown,
            "decision":"indeterminate","upper_defective_count":None,"upper_defective_fraction":None}
    if not missing and not unknown:
        N,n,x=report["population_size"],p["sample_size"],counts["fail"]
        U=upper_bound(N,n,x,frac(p["alpha"]))
        report.update(decision="accept" if x<=p["max_defects"] else "reject",
                      upper_defective_count=U,upper_defective_fraction=str(Fraction(U,N)))
    return report


def strict_object(pairs):
    d={}
    for k,v in pairs:
        check(k not in d,"duplicate JSON object key: "+k)
        d[k]=v
    return d


def read_json(path):
    def bad_constant(value):
        raise ValueError("nonfinite JSON constant: "+value)
    return json.loads(Path(path).read_text(encoding="utf-8"),object_pairs_hook=strict_object,
                      parse_constant=bad_constant)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    q=sub.add_parser("size",help="exact minimum sample size for a named defect count")
    q.add_argument("N",type=int);q.add_argument("D",type=int);q.add_argument("--max-defects",type=int,default=0)
    q.add_argument("--alpha",default="0.05")
    q=sub.add_parser("freeze",help="commit canonical roster and decision contract")
    q.add_argument("roster");q.add_argument("--lot-id",required=True);q.add_argument("--criteria",required=True)
    q.add_argument("--sample-size",type=int,required=True);q.add_argument("--max-defects",type=int,default=0)
    q.add_argument("--alpha",default="0.05");q.add_argument("--duplicate-policy",choices=("reject","allow"),default="reject")
    for command in ("draw","assess"):
        q=sub.add_parser(command)
        q.add_argument("plan");q.add_argument("--commitment",required=True);q.add_argument("--seed",required=True)
        if command=="assess":
            q.add_argument("sample");q.add_argument("results")
    a=parser.parse_args(argv)
    try:
        if a.command=="size":
            alpha=frac(a.alpha);n=minimum_n(a.N,a.D,a.max_defects,alpha)
            out={"N":a.N,"D":a.D,"max_defects":a.max_defects,"alpha":str(alpha),"minimum_sample_size":n,
                 "accept_probability_at_n":str(cdf(a.N,a.D,n,a.max_defects)) if n else None}
        elif a.command=="freeze":
            out=freeze(roster_csv(a.roster),a.lot_id,sha256(Path(a.criteria).read_bytes()).hexdigest(),
                       a.sample_size,a.max_defects,a.alpha,a.duplicate_policy)
        elif a.command=="draw":
            out=draw(read_json(a.plan),a.commitment,a.seed)
        else:
            out=assess(read_json(a.plan),a.commitment,a.seed,read_json(a.sample),read_json(a.results))
        print(json.dumps(out,indent=2,ensure_ascii=True))
        if a.command=="assess":
            return {"accept":0,"reject":1,"indeterminate":2}[out["decision"]]
        return 0
    except (ValueError,TypeError,KeyError,ZeroDivisionError,OSError,csv.Error) as exc:
        print("error: "+str(exc),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
