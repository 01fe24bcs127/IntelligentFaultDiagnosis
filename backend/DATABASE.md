# Database Documentation

## Database
MongoDB

## Collections

### fault_rules
Stores fault detection rules, including rule ID, protocol ID,
rule name, conditions, priority and descriptions.

### fault_diagnoses
Stores diagnosis results, including diagnosis ID, rule ID,
fault name, severity, source IP and diagnosis time.

### diagnosis_evidences
Stores evidence associated with diagnosis results, including
evidence ID, diagnosis ID, log ID and evidence description.

## Fault Catalogue
The faultCatalogue.csv file contains 35 predefined fault rules
used by the catalogue import script.
