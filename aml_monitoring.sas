/*=====================================================================
  PROJECT : AML Transaction Monitoring & Alert Prioritization (SAS)
  PURPOSE : Detect suspicious activity with rule-based scenarios,
            score customers, build a prioritized investigator queue,
            validate detection, and draft SAR-style narratives.
  DATA    : 100% synthetic (no real customer data).
  RUN IN  : SAS OnDemand for Academics / SAS Studio / SAS 9.4
  AUTHOR  : <your name>
=====================================================================*/

/*---- 0. CONFIG ----------------------------------------------------*/
/* Change outpath to a permanent folder, e.g. /home/u12345678/aml    */
%let outpath = %sysfunc(pathname(work));
%let seed    = 2026;

options nodate nonumber;

/*---- 1. KYC / CUSTOMER MASTER ------------------------------------*/
data customers;
    call streaminit(&seed);
    length cust_id $8 risk_rating $6;
    format kyc_date date9.;
    do i = 1 to 500;
        cust_id = cats('C', put(i, z6.));
        r = rand('uniform');
        if      r < 0.80 then risk_rating = 'LOW';
        else if r < 0.95 then risk_rating = 'MEDIUM';
        else                  risk_rating = 'HIGH';
        pep_flag = (rand('uniform') < 0.02);
        if i in (3, 17, 25) then pep_flag = 1;       /* seeded PEPs */
        kyc_date = '01JAN2024'd + floor(rand('uniform') * 600);
        output;
    end;
    drop i r;
run;

/*---- 2. TRANSACTIONS: normal behaviour ---------------------------*/
data txn_base;
    call streaminit(&seed);
    length txn_id $10 cust_id $8 channel $8 txn_type $2 cpty_country $2;
    format txn_date date9. amount comma12.2;
    do n = 1 to 20000;
        txn_id   = cats('T', put(n, z8.));
        cust_id  = cats('C', put(ceil(rand('uniform') * 500), z6.));
        txn_date = '01JAN2026'd + floor(rand('uniform') * 180);
        channel  = choosec(rand('table', .30, .20, .30, .20),
                           'CASH', 'WIRE', 'CARD', 'UPI');
        txn_type = ifc(rand('uniform') < 0.5, 'CR', 'DR');
        amount   = round(exp(rand('normal', 6.5, 1.0)), 0.01);
        cpty_country = choosec(rand('table', .92, .03, .02, .01, .01, .01),
                               'IN', 'US', 'GB', 'AE', 'IR', 'MM');
        output;
    end;
    drop n;
run;

/*---- 3. TRANSACTIONS: seeded typologies (ground truth) -----------*/
data txn_inject;
    call streaminit(99);
    length txn_id $10 cust_id $8 channel $8 txn_type $2 cpty_country $2;
    format txn_date date9. amount comma12.2;
    retain k 0;

    /* A) Structuring: C000001-C000012, 5 cash deposits just under 10k */
    do c = 1 to 12;
        cust_id = cats('C', put(c, z6.));
        base = '01MAR2026'd + floor(rand('uniform') * 60);
        do j = 1 to 5;
            k + 1; txn_id = cats('X', put(k, z8.));
            txn_date = base + floor(rand('uniform') * 5);
            channel = 'CASH'; txn_type = 'CR'; cpty_country = 'IN';
            amount = round(8500 + rand('uniform') * 1400, 0.01);
            output;
        end;
    end;

    /* B) Pass-through / mule: C000013-C000022, funds in then out */
    do c = 13 to 22;
        cust_id = cats('C', put(c, z6.));
        base = '05JUN2026'd;
        do j = 1 to 3;
            k + 1; txn_id = cats('X', put(k, z8.));
            txn_date = base + j * 2; channel = 'WIRE'; txn_type = 'CR'; cpty_country = 'IN';
            amount = round(20000 + rand('uniform') * 5000, 0.01);
            cr_amt = amount; output;
            k + 1; txn_id = cats('X', put(k, z8.));
            txn_date = base + j * 2 + 1; txn_type = 'DR';
            amount = round(cr_amt * 0.97, 0.01); output;
        end;
    end;

    /* C) High-risk geography wires: C000023-C000030 */
    do c = 23 to 30;
        cust_id = cats('C', put(c, z6.));
        do j = 1 to 3;
            k + 1; txn_id = cats('X', put(k, z8.));
            txn_date = '10APR2026'd + floor(rand('uniform') * 40);
            channel = 'WIRE'; txn_type = 'DR';
            cpty_country = ifc(rand('uniform') < 0.5, 'IR', 'MM');
            amount = round(4000 + rand('uniform') * 5000, 0.01);
            output;
        end;
    end;

    /* D) Velocity burst: C000031-C000036, 10 card debits in one day */
    do c = 31 to 36;
        cust_id = cats('C', put(c, z6.));
        base = '15MAY2026'd + c;
        do j = 1 to 10;
            k + 1; txn_id = cats('X', put(k, z8.));
            txn_date = base; channel = 'CARD'; txn_type = 'DR'; cpty_country = 'IN';
            amount = round(200 + rand('uniform') * 800, 0.01);
            output;
        end;
    end;
    drop c j k base cr_amt;
run;

data txn;
    set txn_base txn_inject;
run;

proc sort data=txn; by cust_id txn_date; run;

/*---- 4. DETECTION SCENARIOS --------------------------------------*/
/* R1 Structuring: 3+ cash deposits of 8,000-9,999 within 7 days     */
data cash_sub;
    set txn;
    where channel = 'CASH' and txn_type = 'CR' and 8000 <= amount < 10000;
run;

proc sql;
    create table r1_windows as
    select a.cust_id, a.txn_date,
           count(*)      as n_txn,
           sum(b.amount) as tot_amt
    from cash_sub a
         inner join cash_sub b
           on a.cust_id = b.cust_id
          and b.txn_date between a.txn_date - 6 and a.txn_date
    group by a.cust_id, a.txn_date
    having count(*) >= 3;

    create table r1 as
    select cust_id,
           'R1' as rule_id length=3,
           'Structuring: 3+ sub-threshold cash deposits in 7 days' as rule_desc length=80,
           45   as weight,
           min(txn_date) as first_date format=date9.,
           max(tot_amt)  as metric_amt format=comma12.
    from r1_windows
    group by cust_id;

    /* R2 Large cash deposit >= 10,000 */
    create table r2 as
    select cust_id,
           'R2' as rule_id length=3,
           'Large cash deposit >= 10,000' as rule_desc length=80,
           15   as weight,
           min(txn_date) as first_date format=date9.,
           sum(amount)   as metric_amt format=comma12.
    from txn
    where channel = 'CASH' and txn_type = 'CR' and amount >= 10000
    group by cust_id;

    /* R3 Pass-through: monthly credits >= 50k and debits 85-105% of credits */
    create table r3_month as
    select cust_id,
           intnx('month', txn_date, 0) as mth format=monyy7.,
           sum(case when txn_type = 'CR' then amount else 0 end) as cr,
           sum(case when txn_type = 'DR' then amount else 0 end) as dr
    from txn
    group by cust_id, calculated mth;

    create table r3 as
    select cust_id,
           'R3' as rule_id length=3,
           'Pass-through: funds in and out within the month' as rule_desc length=80,
           40   as weight,
           min(mth) as first_date format=date9.,
           max(cr)  as metric_amt format=comma12.
    from r3_month
    where cr >= 50000 and dr / cr between 0.85 and 1.05
    group by cust_id;

    /* R4 High-risk geography: 2+ wires to IR/MM/KP totalling >= 5,000 */
    create table r4 as
    select cust_id,
           'R4' as rule_id length=3,
           'Repeated wires to high-risk jurisdictions' as rule_desc length=80,
           30   as weight,
           min(txn_date) as first_date format=date9.,
           sum(amount)   as metric_amt format=comma12.
    from txn
    where channel = 'WIRE' and cpty_country in ('IR', 'MM', 'KP')
    group by cust_id
    having count(*) >= 2 and sum(amount) >= 5000;

    /* R5 Velocity: 8+ transactions in a single day */
    create table r5_days as
    select cust_id, txn_date, count(*) as n_txn, sum(amount) as day_amt
    from txn
    group by cust_id, txn_date
    having count(*) >= 8;

    create table r5 as
    select cust_id,
           'R5' as rule_id length=3,
           'Velocity: 8+ transactions in one day' as rule_desc length=80,
           20   as weight,
           min(txn_date) as first_date format=date9.,
           max(day_amt)  as metric_amt format=comma12.
    from r5_days
    group by cust_id;
quit;

data alerts;
    set r1 r2 r3 r4 r5;
run;

/*---- 5. CUSTOMER RISK SCORE & PRIORITY ---------------------------*/
/* Score = scenario weights + PEP uplift (15) + high-risk rating (10) */
proc sql;
    create table cust_score as
    select a.cust_id, c.risk_rating, c.pep_flag,
           count(*)      as n_rules,
           sum(a.weight) as rule_score,
           calculated rule_score + (c.pep_flag * 15)
                                 + (c.risk_rating = 'HIGH') * 10 as risk_score
    from alerts a
         left join customers c on a.cust_id = c.cust_id
    group by a.cust_id, c.risk_rating, c.pep_flag;
quit;

proc sort data=alerts; by cust_id rule_id; run;

data rules_hit;
    set alerts;
    by cust_id;
    length rules $200;
    retain rules;
    if first.cust_id then rules = '';
    rules = catx('; ', rules, rule_id);
    if last.cust_id then output;
    keep cust_id rules;
run;

data queue;
    merge cust_score rules_hit;
    by cust_id;
    length priority $6 action $40;
    if      risk_score >= 70 then do; priority = 'HIGH';   action = 'Escalate - full investigation / SAR review'; end;
    else if risk_score >= 40 then do; priority = 'MEDIUM'; action = 'Analyst review within 5 days'; end;
    else                          do; priority = 'LOW';    action = 'Monitor / auto-close with rationale'; end;
run;

proc sort data=queue; by descending risk_score cust_id; run;

/*---- 6. VALIDATION: did we catch the seeded typologies? ----------*/
data validation;
    set queue(keep=cust_id priority risk_score);
    seeded = (input(substr(cust_id, 2), 6.) <= 36);
run;

proc sql;
    create table detect_summary as
    select 36 as seeded_customers,
           sum(seeded = 1) as seeded_detected,
           sum(seeded = 0) as false_positives,
           calculated seeded_detected / calculated seeded_customers
               as detection_rate format=percent8.1,
           count(*) as total_alerted_customers
    from validation;
quit;

/*---- 7. SAR-STYLE NARRATIVES FOR TOP 5 ---------------------------*/
data _null_;
    set queue(obs=5);
    file "&outpath./sar_narratives.txt";
    put "CASE " cust_id " | Priority: " priority " | Risk score: " risk_score;
    put "Customer was flagged on " n_rules "scenario(s) (" rules ").";
    put "KYC risk rating: " risk_rating ", PEP: " pep_flag ".";
    put "Recommended action: " action;
    put "----------------------------------------------------------";
run;

/*---- 8. REPORTING ------------------------------------------------*/
ods excel file="&outpath./aml_alert_report.xlsx"
    options(sheet_name="Alert Queue" embedded_titles="yes");

title "AML Alert Queue - Prioritized by Risk Score";
proc report data=queue nowd;
    columns cust_id priority risk_score n_rules rules risk_rating pep_flag action;
    define cust_id    / "Customer";
    define priority   / "Priority";
    define risk_score / "Risk Score";
    define n_rules    / "# Scenarios";
    define rules      / "Rules Hit";
    define risk_rating/ "KYC Rating";
    define pep_flag   / "PEP";
    define action     / "Recommended Action";
    compute priority;
        if priority = 'HIGH'   then call define(_col_, 'style', 'style=[background=lightred]');
        if priority = 'MEDIUM' then call define(_col_, 'style', 'style=[background=lightyellow]');
    endcomp;
run;

ods excel options(sheet_name="Scenario Summary");
title "Alerts by Scenario";
proc sql;
    select rule_id, rule_desc, count(distinct cust_id) as customers_alerted,
           sum(metric_amt) as total_amount format=comma14.
    from alerts
    group by rule_id, rule_desc
    order by rule_id;
quit;

ods excel options(sheet_name="Validation");
title "Detection Validation vs Seeded Typologies";
proc print data=detect_summary noobs; run;

ods excel options(sheet_name="Charts");
title "Alerted Customers by Priority";
proc sgplot data=queue;
    vbar priority / datalabel categoryorder=respdesc;
    xaxis label="Priority";
    yaxis label="Customers";
run;

title "Alerts by Scenario";
proc sgplot data=alerts;
    hbar rule_id / datalabel;
    xaxis label="Customers alerted";
run;

ods excel close;
title;

/* Log a quick summary */
proc freq data=queue; tables priority / nocum; run;
