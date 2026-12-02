--  DepRisk formally verified remediation plan checker (ADR 0003, ADR 0044, ADR 0045).
--  Pure integer-only Ada/SPARK core: proves P1-P5 functional correctness and P6 (absence of runtime errors).

with Interfaces; use Interfaces;

package Verifier with
   SPARK_Mode => On
is
   Max_Packages   : constant := 1024;
   Max_Candidates : constant := 64;
   Max_Advisories : constant := 4096;
   Max_Dep_Rules  : constant := 16384;
   Max_Forbidden  : constant := 4096;
   Max_Fixes      : constant := 16384;
   Max_Claims     : constant := 4096;
   Max_Cost       : constant := 1_000_000_000;

   type Pkg_Count is range 0 .. Max_Packages;
   subtype Pkg_Id is Pkg_Count range 1 .. Max_Packages;

   type Cand_Count is range 0 .. Max_Candidates;
   subtype Cand_Id is Cand_Count range 1 .. Max_Candidates;

   type Adv_Count is range 0 .. Max_Advisories;
   subtype Adv_Id is Adv_Count range 1 .. Max_Advisories;

   type Dep_Count is range 0 .. Max_Dep_Rules;
   subtype Dep_Idx is Dep_Count range 1 .. Max_Dep_Rules;

   type Forbid_Count is range 0 .. Max_Forbidden;
   subtype Forbid_Idx is Forbid_Count range 1 .. Max_Forbidden;

   type Fix_Count is range 0 .. Max_Fixes;
   subtype Fix_Idx is Fix_Count range 1 .. Max_Fixes;

   type Claim_Count is range 0 .. Max_Claims;
   subtype Claim_Idx is Claim_Count range 1 .. Max_Claims;

   type Cost_Type is range 0 .. Max_Cost;
   type Total_Cost_Type is range 0 .. Max_Packages * Max_Cost;

   type Package_Record is record
      Cand_Num : Cand_Count := 0;
      Selected : Cand_Count := 0;  --  0 means missing/invalid (fails P1)
      Pinned   : Cand_Count := 0;  --  0 means not pinned
   end record;

   type Dep_Rule_Record is record
      Req_Pkg      : Pkg_Id := 1;
      Req_Cand     : Cand_Id := 1;
      Dep_Pkg      : Pkg_Id := 1;
      Allowed_Mask : Unsigned_64 := 0;
   end record;

   type Forbidden_Record is record
      Pkg  : Pkg_Id := 1;
      Cand : Cand_Id := 1;
   end record;

   type Fix_Record is record
      Adv  : Adv_Id := 1;
      Pkg  : Pkg_Id := 1;
      Cand : Cand_Id := 1;
   end record;

   type Package_Array is array (Pkg_Id) of Package_Record;
   type Cost_Matrix is array (Pkg_Id, Cand_Id) of Cost_Type;
   type Dep_Rule_Array is array (Dep_Idx) of Dep_Rule_Record;
   type Forbidden_Array is array (Forbid_Idx) of Forbidden_Record;
   type Fix_Array is array (Fix_Idx) of Fix_Record;
   type Claim_Array is array (Claim_Idx) of Adv_Id;

   type Problem_Data is record
      Num_Packages  : Pkg_Count := 0;
      Num_Dep_Rules : Dep_Count := 0;
      Num_Forbidden : Forbid_Count := 0;
      Num_Fixes     : Fix_Count := 0;
      Num_Claims    : Claim_Count := 0;
      Budget        : Cost_Type := 0;
      Reported_Cost : Cost_Type := 0;
      Packages      : Package_Array := (others => (0, 0, 0));
      Costs         : Cost_Matrix := (others => (others => 0));
      Dep_Rules     : Dep_Rule_Array := (others => (1, 1, 1, 0));
      Forbidden     : Forbidden_Array := (others => (1, 1));
      Fixes         : Fix_Array := (others => (1, 1, 1));
      Claims        : Claim_Array := (others => 1);
   end record;

   type Verdict is record
      Accepted      : Boolean := False;
      P1_Ok         : Boolean := False;
      P2_Ok         : Boolean := False;
      P3_Ok         : Boolean := False;
      P4_Ok         : Boolean := False;
      P5_Ok         : Boolean := False;
      Computed_Cost : Total_Cost_Type := 0;
      Failed_Pkg    : Pkg_Count := 0;
      Failed_Rule   : Dep_Count := 0;
      Failed_Forbid : Forbid_Count := 0;
      Failed_Claim  : Adv_Count := 0;
   end record;

   function Well_Formed (P : Problem_Data) return Boolean is
      ((for all R in 1 .. P.Num_Dep_Rules =>
          P.Dep_Rules (R).Req_Pkg <= P.Num_Packages
          and then P.Dep_Rules (R).Dep_Pkg <= P.Num_Packages));

   --  P1: every package has a valid selected candidate in 1 .. Cand_Num.
   function P1_Valid (P : Problem_Data) return Boolean is
      ((for all I in 1 .. P.Num_Packages =>
          P.Packages (I).Cand_Num >= 1
          and then P.Packages (I).Selected >= 1
          and then P.Packages (I).Selected <= P.Packages (I).Cand_Num));

   function Mask_Allows (Mask : Unsigned_64; C : Cand_Id) return Boolean is
      ((Mask and Shift_Left (Unsigned_64'(1), Natural (C) - 1)) /= 0);

   --  P2: every active dependency rule is satisfied by the selected candidate of Dep_Pkg.
   function P2_Rule_Satisfied (P : Problem_Data; R : Dep_Idx) return Boolean is
      (P.Packages (P.Dep_Rules (R).Req_Pkg).Selected /= P.Dep_Rules (R).Req_Cand
       or else Mask_Allows (P.Dep_Rules (R).Allowed_Mask,
                            P.Packages (P.Dep_Rules (R).Dep_Pkg).Selected))
   with
      Pre => Well_Formed (P) and then P1_Valid (P) and then R <= P.Num_Dep_Rules;

   function P2_Valid (P : Problem_Data) return Boolean is
      ((for all R in 1 .. P.Num_Dep_Rules => P2_Rule_Satisfied (P, R)))
   with
      Pre => Well_Formed (P) and then P1_Valid (P);

   --  P4: pinned packages stay at Pinned, and no forbidden (Pkg, Cand) pair is selected.
   function P4_Pins_Valid (P : Problem_Data) return Boolean is
      ((for all I in 1 .. P.Num_Packages =>
          P.Packages (I).Pinned = 0
          or else P.Packages (I).Selected = P.Packages (I).Pinned));

   function P4_Forbidden_Valid (P : Problem_Data) return Boolean is
      ((for all F in 1 .. P.Num_Forbidden =>
          P.Forbidden (F).Pkg > P.Num_Packages
          or else P.Packages (P.Forbidden (F).Pkg).Selected /= P.Forbidden (F).Cand));

   function P4_Valid (P : Problem_Data) return Boolean is
      (P4_Pins_Valid (P) and then P4_Forbidden_Valid (P));

   --  P5: every claimed fixed advisory is genuinely fixed by the selected candidate of some package.
   function Claim_Fixed (P : Problem_Data; A : Adv_Id) return Boolean is
      ((for some F in 1 .. P.Num_Fixes =>
          P.Fixes (F).Adv = A
          and then P.Fixes (F).Pkg <= P.Num_Packages
          and then P.Packages (P.Fixes (F).Pkg).Selected = P.Fixes (F).Cand));

   function P5_Valid (P : Problem_Data) return Boolean is
      ((for all C in 1 .. P.Num_Claims => Claim_Fixed (P, P.Claims (C))));

   procedure Verify (P : Problem_Data; Res : out Verdict) with
      Pre  => Well_Formed (P),
      Post => (Res.Accepted = (Res.P1_Ok and Res.P2_Ok and Res.P3_Ok and Res.P4_Ok and Res.P5_Ok))
              and then (Res.P1_Ok = P1_Valid (P))
              and then (if Res.P1_Ok then
                           Res.P2_Ok = P2_Valid (P)
                           and then Res.P4_Ok = P4_Valid (P)
                           and then Res.P5_Ok = P5_Valid (P)
                           and then (Res.P3_Ok = (Res.Computed_Cost = Total_Cost_Type (P.Reported_Cost)
                                                  and then Res.Computed_Cost <= Total_Cost_Type (P.Budget))));

end Verifier;
