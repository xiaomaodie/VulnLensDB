-- Run as the MySQL administrator after loading the schema.
-- Create 'vulnlens_web'@'%' with a generated password before granting privileges.
GRANT SELECT ON vulnlens.* TO 'vulnlens_web'@'%';
GRANT INSERT ON vulnlens.course_account TO 'vulnlens_web'@'%';
GRANT INSERT ON vulnlens.course_scan TO 'vulnlens_web'@'%';
