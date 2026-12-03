# Import a compliance control by its numeric ID, as listed under its program
# in the aquasec_cspm_compliance_programs data source.
terraform import aquasec_cspm_compliance_control.https_listeners "$CONTROL_ID"
