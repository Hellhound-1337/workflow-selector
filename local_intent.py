"""Small trained local Multinomial Naive Bayes; advisory output only."""
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from math import exp,log,sqrt
from pathlib import Path
import re
import unicodedata

ROOT=Path(__file__).resolve().parent/"ml_data"
LABELS=("count","sum","reconcile","range-check","other")
SUPPORTED=LABELS[:-1]
TEXT_CAP=320
DATA_CAP=256_000
MODEL_VERSION="a07.multinomial_nb.word12.1"
WORD=re.compile(r"[a-z]+(?:'[a-z]+)?|\d+",re.ASCII)
ABSENT="other"
GATE_SCORE=(.35,.45,.55,.65,.75,.85,.92)
GATE_GAP=(.05,.12,.20,.30,.45)

# The exact typed purpose strings from the existing non-ML workflow. This
# comparison map is not used by the trained predictions or authorization.
TYPED_BASELINE={
    "count local metric rows":"count","total local metric values":"sum",
    "reconcile local metric totals":"reconcile","validate local metric range":"range-check",
}


def normalized(s):
    return " ".join(unicodedata.normalize("NFKC",s).casefold().split())


def terms(text):
    tokens=tuple("#" if x.isdigit() else x for x in WORD.findall(normalized(text)))
    return (*tokens,*(a+" "+b for a,b in zip(tokens,tokens[1:])))


def canonical(doc):
    return json.dumps(doc,sort_keys=True,indent=2,allow_nan=False,ensure_ascii=True).encode("utf-8")+b"\n"


def digest(raw):return hashlib.sha256(raw).hexdigest()


def read_dataset(path):
    with path.open("rb") as fp:raw=fp.read(DATA_CAP+1)
    if len(raw)>DATA_CAP:raise ValueError("Corpus exceeds diagnostic size limit.")
    try:data=json.loads(raw)
    except (json.JSONDecodeError,UnicodeError,RecursionError):raise ValueError("Corpus must be bounded UTF-8 JSON.") from None
    if type(data) is not list or not 1<=len(data)<=2000:raise ValueError("Expected a nonempty bounded corpus list.")
    ids=set();texts=set()
    for row in data:
        if type(row) is not dict or set(row) not in ({"id","text","label"},{"id","text","label","slice"}):
            raise ValueError("Invalid corpus record fields.")
        if not isinstance(row["id"],str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",row["id"]) or row["id"] in ids:
            raise ValueError("Corpus identifiers must be unique alphanumeric tokens.")
        if not isinstance(row["label"],str) or row["label"] not in LABELS or not isinstance(row["text"],str) or not 1<=len(row["text"])<=TEXT_CAP or not terms(row["text"]):
            raise ValueError("Invalid corpus label or text.")
        text=normalized(row["text"])
        if text in texts:raise ValueError("Duplicate normalized text in corpus.")
        if "slice" in row and (not isinstance(row["slice"],str) or not re.fullmatch(r"[a-z][a-z-]{0,35}",row["slice"])):
            raise ValueError("Invalid held-out slice.")
        ids.add(row["id"]);texts.add(text)
    return data,digest(raw)


def disjoint(*corpora):
    seen_ids=set();seen_prompt=set()
    for part in corpora:
        ids={r["id"] for r in part};prompts={normalized(r["text"]) for r in part}
        if seen_ids&ids or seen_prompt&prompts:
            raise ValueError("Training, validation and holdout must be disjoint by identifier and normalized prompt.")
        seen_ids|=ids;seen_prompt|=prompts


@dataclass
class Model:
    vocab:set
    counts:dict
    class_counts:Counter
    totals:dict

    def scores(self,text):
        xs=terms(text)
        observed=[x for x in xs if x in self.vocab]
        if not observed:return None
        n=sum(self.class_counts.values())
        nums=[]
        for name in LABELS:
            denominator=self.totals[name]+len(self.vocab)
            val=log((self.class_counts[name]+1)/(n+len(LABELS)))
            val+=sum(log((self.counts[name][x]+1)/denominator) for x in observed)
            nums.append(val)
        peak=max(nums)
        wealth=[exp(x-peak) for x in nums]
        s=sum(wealth)
        ordered=sorted(((i,wealth[i]/s) for i in range(len(LABELS))),key=lambda x:(-x[1],x[0]))
        return (LABELS[ordered[0][0]],ordered[0][1],ordered[0][1]-ordered[1][1],len(observed)/len(xs))


def fit(data):
    """Learn class priors and token conditional counts from labeled training only."""
    labels=Counter(x["label"] for x in data)
    if any(labels[k]<5 for k in LABELS):raise ValueError("Each class requires five independent labeled training examples.")
    counts={k:Counter() for k in LABELS}
    for row in data:counts[row["label"]].update(terms(row["text"]))
    vocab=set().union(*(x.keys() for x in counts.values()))
    return Model(vocab,counts,labels,{k:sum(x.values()) for k,x in counts.items()})


def recommend(scores,gate):
    if scores is None:return ABSENT,"no_in_vocabulary_features"
    label,raw,gap,coverage=scores
    if label not in SUPPORTED:return ABSENT,"learned_review_class"
    if coverage<gate["feature_coverage"]:return ABSENT,"insufficient_vocabulary_overlap"
    if raw<gate["score"] or gap<gate["margin"]:return ABSENT,"below_validation_selected_threshold"
    return label,"validation_selected_support"


def interval(hits,n):
    if not n:return None
    p=hits/n;z=1.959963984540054
    d=1+z*z/n
    center=(p+z*z/(2*n))/d
    half=z*sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return [max(0.,center-half),min(1.,center+half)]


def metrics(rows,replies):
    m=len(rows)
    accepted=sum(x in SUPPORTED for x in replies)
    correct=sum(x==r["label"] for x,r in zip(replies,rows))
    correct_accepted=sum(x in SUPPORTED and x==r["label"] for x,r in zip(replies,rows))
    unknown=sum(r["label"]==ABSENT for r in rows)
    wrong_accept=accepted-correct_accepted
    return {"cases":m,"recommendations":accepted,"abstentions":m-accepted,"correct_including_review_label":correct,
            "accuracy_ci95_wilson_descriptive":interval(correct,m),
            "correct_recommendations":correct_accepted,"incorrect_recommendations":wrong_accept,
            "empirical_selective_error":wrong_accept/accepted if accepted else None,
            "selective_error_ci95_wilson_descriptive":interval(wrong_accept,accepted),
            "known_review_cases":unknown,
            "recommended_for_review_truth":sum(r["label"]==ABSENT and x in SUPPORTED for x,r in zip(replies,rows))}


def calibrate(data,model):
    if len(data)<15 or {x["label"] for x in data}!=set(LABELS):
        raise ValueError("Validation must include all labels and at least 15 rows.")
    pred=[model.scores(x["text"]) for x in data]
    candidates=[]
    for score in GATE_SCORE:
        for margin in GATE_GAP:
            gate={"score":score,"margin":margin,"feature_coverage":.25}
            evidence=metrics(data,[recommend(x,gate)[0] for x in pred])
            if evidence["recommendations"]>=5 and evidence["empirical_selective_error"]<=.10:
                candidates.append((gate,evidence))
    if not candidates:
        gate={"score":1.0,"margin":1.0,"feature_coverage":1.0}
        return gate,metrics(data,[ABSENT for _ in data])
    return max(candidates,key=lambda x:(x[1]["correct_recommendations"],-x[1]["incorrect_recommendations"],
                                      x[0]["score"],x[0]["margin"]))


def build():
    tr,th=read_dataset(ROOT/"train.json")
    val,vh=read_dataset(ROOT/"validation.json")
    disjoint(tr,val)
    m=fit(tr)
    gate,evidence=calibrate(val,m)
    return m,tr,val,{"model":MODEL_VERSION,"training_sha256":th,"validation_sha256":vh,"train_counts":dict(m.class_counts),
                     "vocabulary":len(m.vocab),"gate":gate,"validation":evidence}


def runtime(text):
    if not isinstance(text,str) or not 1<=len(text.strip())<=TEXT_CAP or any(not c.isprintable() for c in text.strip()):
        raise ValueError("Supply one printable local advisory request, maximum 320 characters.")
    model,tr,val,receipt=build()
    accepted=(ROOT/"calibration.json").read_bytes()
    if accepted!=canonical(receipt):
        raise ValueError("Classifier training or validation is not the frozen supported version.")
    post=model.scores(text.strip())
    name,reason=recommend(post,receipt["gate"])
    return {"status":"recommendation_only" if name in SUPPORTED else "human_review","recommended_kind":name if name in SUPPORTED else None,
            "reason":reason,"model":MODEL_VERSION,"calibration_receipt_sha256":digest(accepted),
            "evidence":{"in_vocabulary_feature_share":post[3] if post else 0.,
                        "raw_model_score":post[1] if post else None,"raw_score_not_calibrated_probability":True},
            "execution_authorized":False,"external_effects":0,
            "next_step":"Review the purpose and independently author a typed local plan. No plan, grant or executable action was created."}


def evaluate(path):
    model,tr,val,frozen=build()
    receipt=(ROOT/"calibration.json").read_bytes()
    if receipt!=canonical(frozen):raise ValueError("Validation freeze differs; no held-out evaluation executed.")
    data,sha=read_dataset(path)
    disjoint(tr,val,data)
    base=[TYPED_BASELINE.get(normalized(r["text"]),ABSENT) for r in data]
    raw=[model.scores(r["text"]) for r in data]
    applied=[recommend(s,frozen["gate"])[0] for s in raw]
    def results(idx):
        pack=[data[i] for i in idx]
        return {"trained":metrics(pack,[applied[i] for i in idx]),"typed_prompt_baseline":metrics(pack,[base[i] for i in idx])}
    i=list(range(len(data)))
    return {"model":MODEL_VERSION,"holdout_sha256":sha,"calibration_receipt_sha256":digest(receipt),
            "holdout":results(i),"slices":{k:results([j for j in i if data[j].get("slice")==k])
                                            for k in sorted({r.get("slice","unspecified") for r in data})},
            "measured_scope":"Synthetic advisory labels only. Intervals are descriptive on these authored prompts, not guarantees on live user populations. No action dispatch or authorization is evaluated by model scores."}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--freeze",action="store_true")
    p.add_argument("--holdout",type=Path)
    a=p.parse_args()
    if a.freeze==bool(a.holdout):p.error("Choose either --freeze or --holdout.")
    print(canonical(build()[3] if a.freeze else evaluate(a.holdout)).decode(),end="")


if __name__=="__main__":main()
