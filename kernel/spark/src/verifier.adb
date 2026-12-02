package body Verifier with
   SPARK_Mode => On
is

   procedure Verify (P : Problem_Data; Res : out Verdict) is
      Total : Total_Cost_Type := 0;
   begin
      Res := (Accepted      => False,
              P1_Ok         => True,
              P2_Ok         => False,
              P3_Ok         => False,
              P4_Ok         => False,
              P5_Ok         => False,
              Computed_Cost => 0,
              Failed_Pkg    => 0,
              Failed_Rule   => 0,
              Failed_Forbid => 0,
              Failed_Claim  => 0);

      --  P1: Uniqueness and candidate-set membership.
      for I in 1 .. P.Num_Packages loop
         if P.Packages (I).Cand_Num < 1
           or else P.Packages (I).Selected < 1
           or else P.Packages (I).Selected > P.Packages (I).Cand_Num
         then
            Res.P1_Ok := False;
            Res.Failed_Pkg := I;
            exit;
         end if;

         pragma Loop_Invariant
           (Res.P1_Ok
            and then (for all J in 1 .. I =>
                        P.Packages (J).Cand_Num >= 1
                        and then P.Packages (J).Selected >= 1
                        and then P.Packages (J).Selected <= P.Packages (J).Cand_Num));
      end loop;

      if not Res.P1_Ok then
         Res.Accepted := False;
         return;
      end if;

      --  P2: Dependency consistency (exact 64-bit candidate allow-mask).
      Res.P2_Ok := True;
      for R in 1 .. P.Num_Dep_Rules loop
         if not P2_Rule_Satisfied (P, R) then
            Res.P2_Ok := False;
            Res.Failed_Rule := R;
            exit;
         end if;

         pragma Loop_Invariant
           (Res.P2_Ok
            and then (for all J in 1 .. R => P2_Rule_Satisfied (P, J)));
      end loop;

      --  P3: Exact overflow-free integer effort budget check.
      for I in 1 .. P.Num_Packages loop
         pragma Loop_Invariant
           (Total <= Total_Cost_Type (I - 1) * Total_Cost_Type (Max_Cost));

         Total := Total + Total_Cost_Type (P.Costs (I, P.Packages (I).Selected));
      end loop;

      Res.Computed_Cost := Total;
      Res.P3_Ok := (Total = Total_Cost_Type (P.Reported_Cost))
                   and then (Total <= Total_Cost_Type (P.Budget));

      --  P4: Policy constraints (pins + forbidden package/candidate pairs).
      Res.P4_Ok := True;
      for I in 1 .. P.Num_Packages loop
         if P.Packages (I).Pinned /= 0
           and then P.Packages (I).Selected /= P.Packages (I).Pinned
         then
            Res.P4_Ok := False;
            Res.Failed_Pkg := I;
            exit;
         end if;

         pragma Loop_Invariant
           (Res.P4_Ok
            and then (for all J in 1 .. I =>
                        P.Packages (J).Pinned = 0
                        or else P.Packages (J).Selected = P.Packages (J).Pinned));
      end loop;

      if Res.P4_Ok then
         for F in 1 .. P.Num_Forbidden loop
            if P.Forbidden (F).Pkg <= P.Num_Packages
              and then P.Packages (P.Forbidden (F).Pkg).Selected = P.Forbidden (F).Cand
            then
               Res.P4_Ok := False;
               Res.Failed_Forbid := F;
               exit;
            end if;

            pragma Loop_Invariant
              (Res.P4_Ok
               and then (for all J in 1 .. F =>
                           P.Forbidden (J).Pkg > P.Num_Packages
                           or else P.Packages (P.Forbidden (J).Pkg).Selected /= P.Forbidden (J).Cand));
         end loop;
      end if;

      --  P5: Every claimed fixed advisory must be genuinely fixed by a selected candidate.
      Res.P5_Ok := True;
      for C in 1 .. P.Num_Claims loop
         declare
            Found : Boolean := False;
            Adv   : constant Adv_Id := P.Claims (C);
         begin
            for F in 1 .. P.Num_Fixes loop
               if P.Fixes (F).Adv = Adv
                 and then P.Fixes (F).Pkg <= P.Num_Packages
                 and then P.Packages (P.Fixes (F).Pkg).Selected = P.Fixes (F).Cand
               then
                  Found := True;
                  exit;
               end if;

               pragma Loop_Invariant
                 (not Found
                  and then (for all J in 1 .. F =>
                              not (P.Fixes (J).Adv = Adv
                                   and then P.Fixes (J).Pkg <= P.Num_Packages
                                   and then P.Packages (P.Fixes (J).Pkg).Selected = P.Fixes (J).Cand)));
            end loop;

            if not Found then
               Res.P5_Ok := False;
               Res.Failed_Claim := Adv;
               exit;
            end if;
         end;

         pragma Loop_Invariant
           (Res.P5_Ok
            and then (for all J in 1 .. C => Claim_Fixed (P, P.Claims (J))));
      end loop;

      Res.Accepted := Res.P1_Ok
                      and then Res.P2_Ok
                      and then Res.P3_Ok
                      and then Res.P4_Ok
                      and then Res.P5_Ok;
   end Verify;

end Verifier;
