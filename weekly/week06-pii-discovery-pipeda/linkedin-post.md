Most data maps tell you where personal information is supposed to be. The useful question is where it shouldn't be.

For week 6 of my 53-project series, I built a PII discovery tool for PIPEDA and GDPR. It finds SINs, health card numbers, dates of birth and contact data across files, masks every value, and builds a data inventory with owners and retention status. Then it checks that inventory against the data register.

On a synthetic credit union's file share:

- The same name + DOB + SIN combination was fine in the HR file, and Critical in the KYC export, a support ticket and an orphaned CRM workbook. Context decides the risk, not the data type.
- KYC records needed a floor and a ceiling. Some rows were past five years from account closure and could go. Others were still under FINTRAC's minimum and had to stay.
- The "de-identified" analytics extract still had full DOB and postal code in every row, and two email addresses.
- The rotated API log was 168 days past its 90-day retention, with contact data in DEBUG payloads.

What I'd tell any privacy or AML programme: retention has to work at the row level, and "indefinite" is not a retention period.

All data is synthetic, from non-issued and reserved ranges.

https://github.com/mshshuvo/Cyber-Projects/tree/main/weekly/week06-pii-discovery-pipeda

#Privacy #PIPEDA #GDPR #DataGovernance #GRC
