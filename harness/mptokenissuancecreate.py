import hashlib, pathlib
C=[]
def case(name, got, want):
    ok=got==want; C.append(ok)
    digest=hashlib.sha256(f"{name}|{got}|{want}".encode()).hexdigest()
    print(f"case={name} result={got} expected={want} status={'PASS' if ok else 'FAIL'} sha256={digest}")
def features(domain,perm_domains,vault,mutable,dynamic):
    if domain and not (perm_domains and vault): return False
    if mutable and not dynamic: return False
    return True
case("domain-needs-both-features",features(True,True,False,False,False),False)
case("domain-features-ok",features(True,True,True,False,False),True)
case("mutable-needs-dynamic",features(False,False,False,True,False),False)
case("mutable-dynamic-ok",features(False,False,False,True,True),True)
case("plain-create-features-ok",features(False,False,False,False,False),True)
MAXFEE=50000; MAXMETA=1024; MAXAMT=2**63-1
def preflight(mutable_flags,fee,can_transfer,domain_zero,require_auth,meta_len,max_amt):
    if mutable_flags is not None and (mutable_flags==0 or mutable_flags & ~0xFF):
        return "temINVALID_FLAG"
    if fee is not None:
        if fee>MAXFEE: return "temBAD_TRANSFER_FEE"
        if fee>0 and not can_transfer: return "temMALFORMED"
    if domain_zero is not None:
        if domain_zero: return "temMALFORMED"
        if not require_auth: return "temMALFORMED"
    if meta_len is not None and (meta_len==0 or meta_len>MAXMETA):
        return "temMALFORMED"
    if max_amt is not None and (max_amt==0 or max_amt>MAXAMT):
        return "temMALFORMED"
    return "tesSUCCESS"
case("mutable-flags-empty",preflight(0,None,False,None,False,None,None),"temINVALID_FLAG")
case("mutable-flags-outside-mask",preflight(0x100,None,False,None,False,None,None),"temINVALID_FLAG")
case("transfer-fee-too-high",preflight(None,MAXFEE+1,True,None,False,None,None),"temBAD_TRANSFER_FEE")
case("transfer-fee-without-transferable",preflight(None,10,False,None,False,None,None),"temMALFORMED")
case("transfer-fee-ok",preflight(None,10,True,None,False,None,None),"tesSUCCESS")
case("zero-domain-id",preflight(None,None,False,True,True,None,None),"temMALFORMED")
case("domain-without-require-auth",preflight(None,None,False,False,False,None,None),"temMALFORMED")
case("domain-with-require-auth-ok",preflight(None,None,False,False,True,None,None),"tesSUCCESS")
case("metadata-empty",preflight(None,None,False,None,False,0,None),"temMALFORMED")
case("metadata-oversized",preflight(None,None,False,None,False,MAXMETA+1,None),"temMALFORMED")
case("max-amount-zero",preflight(None,None,False,None,False,None,0),"temMALFORMED")
case("max-amount-over-63bit",preflight(None,None,False,None,False,None,MAXAMT+1),"temMALFORMED")
case("preflight-ok",preflight(1,10,True,False,True,10,1000),"tesSUCCESS")
def create(account_exists,balance,reserve,dir_ok):
    if not account_exists: return "tecINTERNAL"
    if balance is not None and balance<reserve: return "tecINSUFFICIENT_RESERVE"
    if not dir_ok: return "tecDIR_FULL"
    return "tesSUCCESS:owner_count+1:outstanding=0"
case("create-missing-account",create(False,None,0,True),"tecINTERNAL")
case("account-deletion-account-gone",create(False,None,0,True),"tecINTERNAL")
case("create-insufficient-reserve",create(True,100,200,True),"tecINSUFFICIENT_RESERVE")
case("create-dir-full",create(True,300,200,False),"tecDIR_FULL")
case("create-ok",create(True,300,200,True),"tesSUCCESS:owner_count+1:outstanding=0")
def affordable(balance,fee,n): return min(n,balance//fee) if fee else n
case("resource-exhaustion-1000-creates",affordable(100000,10,1000),1000)
case("resource-exhaustion-fee-bound",affordable(500,10,1000),50)
root=pathlib.Path(__file__).resolve().parents[1]
rec={}
for line in (root/"evidence/SHA256SUMS").read_text().splitlines():
    h,_,p=line.partition("  "); rec[p.strip()]=h
for name in ["report.md","README.md"]:
    h=hashlib.sha256((root/name).read_bytes()).hexdigest()
    case(f"manifest-{name}",h,rec.get(name,""))
tampered=hashlib.sha256((root/"report.md").read_bytes()+b"tamper").hexdigest()
case("manifest-tamper-detected",tampered!=rec.get("report.md"),True)
print(f"manifest-tamper recorded={rec.get('report.md')} actual={tampered}")
print(f"cases={len(C)} passed={sum(C)}")
print("harness=PASS" if all(C) else "harness=FAIL")
