--  Minimal I/O shell for the formally verified DepRisk Ada/SPARK kernel (ADR 0044, ADR 0045).
--  Reads kernel-input.v1 from stdin, invokes Verifier.Verify, and emits ACCEPT (exit 0),
--  REJECT <P1..P5> <detail> (exit 2), or ERROR <detail> (exit 4).

pragma SPARK_Mode (Off);

with Ada.Command_Line;
with Ada.Text_IO;
with Interfaces; use Interfaces;
with Verifier;   use Verifier;

procedure Main is
   Problem : access Problem_Data := new Problem_Data;

   type Int_Array is array (Positive range <>) of Long_Long_Integer;

   procedure Fail_Input (Msg : String) is
   begin
      Ada.Text_IO.Put_Line ("ERROR " & Msg);
      Ada.Command_Line.Set_Exit_Status (4);
   end Fail_Input;

   function Trim_CR (S : String) return String is
   begin
      if S'Length > 0 and then S (S'Last) = Character'Val (13) then
         return S (S'First .. S'Last - 1);
      end if;
      return S;
   end Trim_CR;

   procedure Parse_Ints (S : String; Start_Pos : Positive; Nums : out Int_Array; Count : out Natural; Ok : out Boolean) is
      Pos : Positive := Start_Pos;
      Val : Long_Long_Integer;
   begin
      Nums := (others => 0);
      Count := 0;
      Ok := True;

      while Pos <= S'Last loop
         while Pos <= S'Last and then S (Pos) = ' ' loop
            Pos := Pos + 1;
         end loop;

         exit when Pos > S'Last;

         if Count >= Nums'Length then
            Ok := False;
            return;
         end if;

         Val := 0;
         if S (Pos) < '0' or else S (Pos) > '9' then
            Ok := False;
            return;
         end if;

         while Pos <= S'Last and then S (Pos) >= '0' and then S (Pos) <= '9' loop
            if Val > 2_000_000_000 then
               Ok := False;
               return;
            end if;
            Val := Val * 10 + Long_Long_Integer (Character'Pos (S (Pos)) - Character'Pos ('0'));
            Pos := Pos + 1;
         end loop;

         Count := Count + 1;
         Nums (Nums'First + Count - 1) := Val;
      end loop;
   end Parse_Ints;

   function Starts_With (S, Prefix : String) return Boolean is
   begin
      return S'Length >= Prefix'Length
        and then S (S'First .. S'First + Prefix'Length - 1) = Prefix;
   end Starts_With;

   Seen_Header : Boolean := False;
   Seen_End    : Boolean := False;
   Dep_Idx_Cur : Dep_Count := 0;
   Fbd_Idx_Cur : Forbid_Count := 0;
   Fix_Idx_Cur : Fix_Count := 0;
   Clm_Idx_Cur : Claim_Count := 0;
   Nums        : Int_Array (1 .. 72);
   Count       : Natural;
   Ok          : Boolean;
   Res         : Verdict;
   Line_Buf    : String (1 .. 4096);
   Line_Last   : Natural;
begin
   while not Ada.Text_IO.End_Of_File loop
      Ada.Text_IO.Get_Line (Line_Buf, Line_Last);
      if Line_Last = Line_Buf'Last and then not Ada.Text_IO.End_Of_Line then
         Fail_Input ("line exceeds 4096-byte limit");
         return;
      end if;

      declare
         Line : constant String := Trim_CR (Line_Buf (1 .. Line_Last));
      begin
         if Line'Length = 0 then
            null;
         elsif Line = "KERNEL_INPUT 1" then
            Seen_Header := True;
         elsif Line = "END" then
            Seen_End := True;
            exit;
         elsif not Seen_Header then
            Fail_Input ("missing KERNEL_INPUT 1 header");
            return;
         elsif Starts_With (Line, "COUNTS ") then
            Parse_Ints (Line, Line'First + 7, Nums, Count, Ok);
            if not Ok or else Count /= 6
              or else Nums (1) > Max_Packages
              or else Nums (2) > Max_Advisories
              or else Nums (3) > Max_Dep_Rules
              or else Nums (4) > Max_Forbidden
              or else Nums (5) > Max_Fixes
              or else Nums (6) > Max_Claims
            then
               Fail_Input ("invalid COUNTS line");
               return;
            end if;
            Problem.Num_Packages := Pkg_Count (Nums (1));
         elsif Starts_With (Line, "BUDGET ") then
            Parse_Ints (Line, Line'First + 7, Nums, Count, Ok);
            if not Ok or else Count /= 2
              or else Nums (1) > Max_Cost
              or else Nums (2) > Max_Cost
            then
               Fail_Input ("invalid BUDGET line");
               return;
            end if;
            Problem.Budget := Cost_Type (Nums (1));
            Problem.Reported_Cost := Cost_Type (Nums (2));
         elsif Starts_With (Line, "PKG ") then
            Parse_Ints (Line, Line'First + 4, Nums, Count, Ok);
            if not Ok or else Count /= 4
              or else Nums (1) < 1 or else Nums (1) > Long_Long_Integer (Problem.Num_Packages)
              or else Nums (2) > Max_Candidates
              or else Nums (3) > Max_Candidates
              or else Nums (4) > Max_Candidates
            then
               Fail_Input ("invalid PKG line");
               return;
            end if;
            Problem.Packages (Pkg_Id (Nums (1))) :=
              (Cand_Num => Cand_Count (Nums (2)),
               Selected => Cand_Count (Nums (3)),
               Pinned   => Cand_Count (Nums (4)));
         elsif Starts_With (Line, "CAND ") then
            Parse_Ints (Line, Line'First + 5, Nums, Count, Ok);
            if not Ok or else Count /= 3
              or else Nums (1) < 1 or else Nums (1) > Long_Long_Integer (Problem.Num_Packages)
              or else Nums (2) < 1 or else Nums (2) > Max_Candidates
              or else Nums (3) > Max_Cost
            then
               Fail_Input ("invalid CAND line");
               return;
            end if;
            Problem.Costs (Pkg_Id (Nums (1)), Cand_Id (Nums (2))) := Cost_Type (Nums (3));
         elsif Starts_With (Line, "DEP ") then
            Parse_Ints (Line, Line'First + 4, Nums, Count, Ok);
            if not Ok or else Count < 4
              or else Dep_Idx_Cur >= Max_Dep_Rules
              or else Nums (1) < 1 or else Nums (1) > Long_Long_Integer (Problem.Num_Packages)
              or else Nums (2) < 1 or else Nums (2) > Max_Candidates
              or else Nums (3) < 1 or else Nums (3) > Long_Long_Integer (Problem.Num_Packages)
              or else Nums (4) /= Long_Long_Integer (Count - 4)
            then
               Fail_Input ("invalid DEP line");
               return;
            end if;
            declare
               Mask : Unsigned_64 := 0;
            begin
               for K in 5 .. Count loop
                  if Nums (K) < 1 or else Nums (K) > Max_Candidates then
                     Fail_Input ("invalid DEP allowed candidate");
                     return;
                  end if;
                  Mask := Mask or Shift_Left (Unsigned_64'(1), Natural (Nums (K)) - 1);
               end loop;
               Dep_Idx_Cur := Dep_Idx_Cur + 1;
               Problem.Dep_Rules (Dep_Idx_Cur) :=
                 (Req_Pkg      => Pkg_Id (Nums (1)),
                  Req_Cand     => Cand_Id (Nums (2)),
                  Dep_Pkg      => Pkg_Id (Nums (3)),
                  Allowed_Mask => Mask);
            end;
         elsif Starts_With (Line, "FORBID ") then
            Parse_Ints (Line, Line'First + 7, Nums, Count, Ok);
            if not Ok or else Count /= 2
              or else Fbd_Idx_Cur >= Max_Forbidden
              or else Nums (1) < 1 or else Nums (1) > Max_Packages
              or else Nums (2) < 1 or else Nums (2) > Max_Candidates
            then
               Fail_Input ("invalid FORBID line");
               return;
            end if;
            Fbd_Idx_Cur := Fbd_Idx_Cur + 1;
            Problem.Forbidden (Fbd_Idx_Cur) := (Pkg => Pkg_Id (Nums (1)), Cand => Cand_Id (Nums (2)));
         elsif Starts_With (Line, "FIX ") then
            Parse_Ints (Line, Line'First + 4, Nums, Count, Ok);
            if not Ok or else Count /= 3
              or else Fix_Idx_Cur >= Max_Fixes
              or else Nums (1) < 1 or else Nums (1) > Max_Advisories
              or else Nums (2) < 1 or else Nums (2) > Max_Packages
              or else Nums (3) < 1 or else Nums (3) > Max_Candidates
            then
               Fail_Input ("invalid FIX line");
               return;
            end if;
            Fix_Idx_Cur := Fix_Idx_Cur + 1;
            Problem.Fixes (Fix_Idx_Cur) :=
              (Adv => Adv_Id (Nums (1)), Pkg => Pkg_Id (Nums (2)), Cand => Cand_Id (Nums (3)));
         elsif Starts_With (Line, "CLAIM ") then
            Parse_Ints (Line, Line'First + 6, Nums, Count, Ok);
            if not Ok or else Count /= 1
              or else Clm_Idx_Cur >= Max_Claims
              or else Nums (1) < 1 or else Nums (1) > Max_Advisories
            then
               Fail_Input ("invalid CLAIM line");
               return;
            end if;
            Clm_Idx_Cur := Clm_Idx_Cur + 1;
            Problem.Claims (Clm_Idx_Cur) := Adv_Id (Nums (1));
         else
            Fail_Input ("unrecognized record");
            return;
         end if;
      end;
   end loop;

   if not Seen_Header or else not Seen_End then
      Fail_Input ("incomplete kernel input");
      return;
   end if;

   Problem.Num_Dep_Rules := Dep_Idx_Cur;
   Problem.Num_Forbidden := Fbd_Idx_Cur;
   Problem.Num_Fixes     := Fix_Idx_Cur;
   Problem.Num_Claims    := Clm_Idx_Cur;

   Verify (Problem.all, Res);

   if Res.Accepted then
      Ada.Text_IO.Put_Line ("ACCEPT");
      Ada.Command_Line.Set_Exit_Status (0);
   else
      if not Res.P1_Ok then
         Ada.Text_IO.Put_Line ("REJECT P1 invalid or missing selection for package" & Pkg_Count'Image (Res.Failed_Pkg));
      end if;
      if Res.P1_Ok and then not Res.P2_Ok then
         Ada.Text_IO.Put_Line ("REJECT P2 dependency rule" & Dep_Count'Image (Res.Failed_Rule) & " violated");
      end if;
      if Res.P1_Ok and then not Res.P3_Ok then
         Ada.Text_IO.Put_Line ("REJECT P3 computed cost" & Total_Cost_Type'Image (Res.Computed_Cost)
                               & " failed reported/budget check");
      end if;
      if Res.P1_Ok and then not Res.P4_Ok then
         Ada.Text_IO.Put_Line ("REJECT P4 policy constraint violated (pin/forbid)");
      end if;
      if Res.P1_Ok and then not Res.P5_Ok then
         Ada.Text_IO.Put_Line ("REJECT P5 claimed fixed advisory" & Adv_Count'Image (Res.Failed_Claim) & " is not fixed");
      end if;
      Ada.Command_Line.Set_Exit_Status (2);
   end if;
exception
   when others =>
      Fail_Input ("unexpected input error");
end Main;
