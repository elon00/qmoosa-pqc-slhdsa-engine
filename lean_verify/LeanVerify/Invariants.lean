import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_slhdsa_engineSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_slhdsa_engineMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
