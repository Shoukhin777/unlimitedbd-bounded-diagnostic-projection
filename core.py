from __future__ import annotations
import json, hashlib, re

def obj(value, required, optional=()):
    if not isinstance(value,dict) or not required.issubset(value) or set(value)-set(required)-set(optional):
        raise ValueError("invalid object fields")

def label(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}",value):
        raise ValueError("invalid identifier")
    return value

def labels(value):
    if not isinstance(value,list) or len(value)>10000: raise ValueError("invalid identifiers")
    result=[label(x) for x in value]
    if len(set(result))!=len(result): raise ValueError("duplicate identifier")
    return sorted(result)

def integer(value, lo, hi):
    if type(value) is not int or not lo<=value<=hi: raise ValueError("integer out of range")
    return value

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()).hexdigest()
def evaluate(d):
    obj(d,{'payload','allowed_fields','max_depth','max_items','max_chars'})
    allowed=set(labels(d['allowed_fields'])); md=integer(d['max_depth'],0,12); mi=integer(d['max_items'],1,100); mc=integer(d['max_chars'],1,1000)
    if not isinstance(d['payload'],dict): raise ValueError("payload object required")
    counts={'fields':0,'items':0,'depth':0,'strings':0}
    def project(v,depth):
        if depth>md:
            counts['depth']+=1; return None
        if isinstance(v,dict):
            keys=sorted(k for k in v if k in allowed)
            counts['fields']+=len(v)-len(keys); counts['items']+=max(0,len(keys)-mi)
            return {k:project(v[k],depth+1) for k in keys[:mi]}
        if isinstance(v,list):
            counts['items']+=max(0,len(v)-mi)
            return [project(x,depth+1) for x in v[:mi]]
        if isinstance(v,str):
            if len(v)>mc: counts['strings']+=1
            return v[:mc]
        return v
    return {'projection':project(d['payload'],0),'omissions':counts}
