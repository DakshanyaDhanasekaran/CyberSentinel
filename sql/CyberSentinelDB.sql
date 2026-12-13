/* =====================================================================
   CyberSentinelDB  -  Sprint 1 (SQL Server)
   Run top to bottom in SSMS / Azure Data Studio.
   ===================================================================== */

-- Re-runnable: wipes and rebuilds the database every time (Sprint 1 only!).
USE master;
GO
IF DB_ID('CyberSentinelDB') IS NOT NULL
BEGIN
    ALTER DATABASE CyberSentinelDB SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE CyberSentinelDB;
END
GO
CREATE DATABASE CyberSentinelDB;
GO
USE CyberSentinelDB;
GO

/* ---------------------------- S1-T3: DDL ---------------------------- */

CREATE TABLE Client (
    ClientID     INT IDENTITY(1,1) PRIMARY KEY,
    CompanyName  NVARCHAR(100) NOT NULL
);

CREATE TABLE LogSource (
    SourceID    INT IDENTITY(1,1) PRIMARY KEY,
    ClientID    INT           NOT NULL,
    SourceName  NVARCHAR(100) NOT NULL,
    SourceType  NVARCHAR(30)  NOT NULL,
    Status      NVARCHAR(20)  NOT NULL CONSTRAINT DF_LogSource_Status DEFAULT 'Active',
    CONSTRAINT FK_LogSource_Client FOREIGN KEY (ClientID) REFERENCES Client(ClientID),
    CONSTRAINT CK_LogSource_Type   CHECK (SourceType IN ('Firewall','Server','Endpoint')),
    CONSTRAINT CK_LogSource_Status CHECK (Status IN ('Active','Offline','Suppressed'))
);

CREATE TABLE Analyst (
    AnalystID  INT IDENTITY(1,1) PRIMARY KEY,
    FirstName  NVARCHAR(50)  NOT NULL,
    LastName   NVARCHAR(50)  NOT NULL,
    Email      NVARCHAR(100) NOT NULL,
    CONSTRAINT UQ_Analyst_Email UNIQUE (Email)
);

CREATE TABLE SecurityEvent (
    EventID     BIGINT IDENTITY(1,1) PRIMARY KEY,
    SourceID    INT            NOT NULL,
    EventType   NVARCHAR(50)   NOT NULL,
    Severity    NVARCHAR(20)   NOT NULL,
    RawMessage  NVARCHAR(500)  NULL,
    OccurredAt  DATETIME2(6)   NOT NULL,
    CONSTRAINT FK_SecurityEvent_Source FOREIGN KEY (SourceID) REFERENCES LogSource(SourceID),
    CONSTRAINT CK_SecurityEvent_Severity CHECK (Severity IN ('Low','Medium','High','Critical'))
);

-- Speeds up "recent events for this source" lookups (sliding window)
CREATE INDEX IX_SecurityEvent_Source_Time ON SecurityEvent (SourceID, OccurredAt);

CREATE TABLE CorrelationRule (
    RuleID             INT IDENTITY(1,1) PRIMARY KEY,
    RuleName           NVARCHAR(100) NOT NULL,
    PatternDescription NVARCHAR(300) NOT NULL,
    WindowSeconds      INT           NOT NULL,
    Active             BIT           NOT NULL CONSTRAINT DF_Rule_Active DEFAULT 1,
    CONSTRAINT CK_Rule_Window CHECK (WindowSeconds > 0)
);

CREATE TABLE Incident (
    IncidentID         INT IDENTITY(1,1) PRIMARY KEY,
    ClientID           INT          NOT NULL,
    RuleID             INT          NOT NULL,
    Severity           NVARCHAR(20) NOT NULL,
    RaisedAt           DATETIME2(6) NOT NULL,
    Status             NVARCHAR(20) NOT NULL CONSTRAINT DF_Incident_Status DEFAULT 'Open',
    AssignedAnalystID  INT          NULL,   -- NULL until someone is assigned
    CONSTRAINT FK_Incident_Client  FOREIGN KEY (ClientID)          REFERENCES Client(ClientID),
    CONSTRAINT FK_Incident_Rule    FOREIGN KEY (RuleID)            REFERENCES CorrelationRule(RuleID),
    CONSTRAINT FK_Incident_Analyst FOREIGN KEY (AssignedAnalystID) REFERENCES Analyst(AnalystID),
    CONSTRAINT CK_Incident_Severity CHECK (Severity IN ('Low','Medium','High','Critical')),
    CONSTRAINT CK_Incident_Status   CHECK (Status IN ('Open','Assigned','Closed'))
);
GO

/* ------------------------ S1-T4: Sample data ------------------------ */

INSERT INTO Client (CompanyName) VALUES
 ('Aurora Textiles'), ('BlueWave Logistics'), ('Cedar Health Labs'), ('Delta Foods'),
 ('Everest Finance'), ('Falcon Motors'), ('Greenfield Retail'), ('Horizon Telecom'),
 ('Indigo Pharma'), ('Jupiter Energy');

-- 3 sources per client = 30 sources (SourceID 1..30 on a fresh database)
INSERT INTO LogSource (ClientID, SourceName, SourceType)
SELECT c.ClientID, CONCAT(c.CompanyName, ' - ', t.SourceType, ' 01'), t.SourceType
FROM Client c
CROSS JOIN (VALUES ('Firewall'), ('Server'), ('Endpoint')) AS t(SourceType);

INSERT INTO Analyst (FirstName, LastName, Email) VALUES
 ('Asha','Kumar','asha.kumar@aegis.example'),   ('Bala','Raman','bala.raman@aegis.example'),
 ('Charu','Nair','charu.nair@aegis.example'),   ('Dev','Patel','dev.patel@aegis.example'),
 ('Esha','Iyer','esha.iyer@aegis.example'),     ('Farid','Khan','farid.khan@aegis.example'),
 ('Gita','Menon','gita.menon@aegis.example'),   ('Hari','Prasad','hari.prasad@aegis.example'),
 ('Isha','Reddy','isha.reddy@aegis.example'),   ('Jai','Singh','jai.singh@aegis.example');

INSERT INTO CorrelationRule (RuleName, PatternDescription, WindowSeconds, Active) VALUES
 ('Brute Force Login',      'THRESHOLD: 5 LOGIN_FAILED events from one source',                          60,  1),
 ('Port Scan Burst',        'THRESHOLD: 10 PORT_SCAN events from one source',                            30,  1),
 ('Malware Outbreak',       'THRESHOLD: 3 MALWARE_DETECTED events from one source',                      120, 1),
 ('Credential Stuffing',    'THRESHOLD: 20 LOGIN_FAILED events from one source',                         120, 1),
 ('Account Takeover',       'SEQUENCE: LOGIN_FAILED -> LOGIN_SUCCESS -> PRIVILEGE_ESCALATION',           300, 1),
 ('Recon then Exploit',     'SEQUENCE: PORT_SCAN -> LOGIN_FAILED -> LOGIN_SUCCESS',                      300, 1),
 ('Data Exfil Staging',     'SEQUENCE: PRIVILEGE_ESCALATION -> FILE_ACCESS -> DATA_TRANSFER',            600, 1),
 ('Ransomware Behaviour',   'SEQUENCE: FILE_ACCESS -> MALWARE_DETECTED -> FILE_ENCRYPTED',               600, 1),
 ('Legacy Rule (disabled)', 'THRESHOLD: 50 FILE_ACCESS events from one source',                          900, 0),
 ('Source Went Silent',     'SYSTEM: no events from a source for 5 minutes (raised by the silent sweep)', 300, 1);

-- 300 events spread over the 30 sources (highest-volume table: needs 200+)
;WITH n AS (
    SELECT TOP (300) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i
    FROM sys.all_objects a CROSS JOIN sys.all_objects b
)
INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt)
SELECT ((n.i - 1) % 30) + 1,
       e.EventType,
       CHOOSE((n.i % 4) + 1, 'Low', 'Medium', 'High', 'Critical'),
       CONCAT('Simulated ', e.EventType, ' event #', n.i),
       DATEADD(SECOND, -n.i * 37, SYSUTCDATETIME())
FROM n
CROSS APPLY (SELECT CHOOSE((n.i % 6) + 1, 'LOGIN_FAILED', 'LOGIN_SUCCESS', 'PORT_SCAN',
                           'PRIVILEGE_ESCALATION', 'FILE_ACCESS', 'MALWARE_DETECTED') AS EventType) e;

INSERT INTO Incident (ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID) VALUES
 (1,  1, 'High',     DATEADD(MINUTE, -50, SYSUTCDATETIME()), 'Open',     NULL),
 (2,  2, 'Medium',   DATEADD(MINUTE, -45, SYSUTCDATETIME()), 'Assigned', 1),
 (3,  3, 'Critical', DATEADD(MINUTE, -40, SYSUTCDATETIME()), 'Assigned', 2),
 (4,  5, 'Critical', DATEADD(MINUTE, -35, SYSUTCDATETIME()), 'Open',     NULL),
 (5,  6, 'High',     DATEADD(MINUTE, -30, SYSUTCDATETIME()), 'Closed',   3),
 (6,  7, 'High',     DATEADD(MINUTE, -25, SYSUTCDATETIME()), 'Open',     NULL),
 (7,  8, 'Critical', DATEADD(MINUTE, -20, SYSUTCDATETIME()), 'Assigned', 4),
 (8,  10,'Low',      DATEADD(MINUTE, -15, SYSUTCDATETIME()), 'Open',     NULL),
 (9,  4, 'Medium',   DATEADD(MINUTE, -10, SYSUTCDATETIME()), 'Closed',   5),
 (10, 1, 'High',     DATEADD(MINUTE, -5,  SYSUTCDATETIME()), 'Open',     NULL);
GO

/* ------------------------ S1-T5: Verify schema ----------------------- */
-- Each test prints PASS/FAIL. "Invalid" inserts SHOULD be rejected.

-- Row counts (expect 10, 30, 10, 300, 10, 10)
SELECT 'Client' AS TableName, COUNT(*) AS Cnt FROM Client UNION ALL
SELECT 'LogSource', COUNT(*) FROM LogSource UNION ALL
SELECT 'Analyst', COUNT(*) FROM Analyst UNION ALL
SELECT 'SecurityEvent', COUNT(*) FROM SecurityEvent UNION ALL
SELECT 'CorrelationRule', COUNT(*) FROM CorrelationRule UNION ALL
SELECT 'Incident', COUNT(*) FROM Incident;

-- UNIQUE: duplicate analyst email must fail
BEGIN TRY
    INSERT INTO Analyst (FirstName, LastName, Email) VALUES ('Dup','User','asha.kumar@aegis.example');
    PRINT 'UNIQUE test: FAIL (duplicate accepted)';
END TRY
BEGIN CATCH PRINT 'UNIQUE test: PASS (rejected)'; END CATCH;

-- FK: event for a non-existent source must fail
BEGIN TRY
    INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt)
    VALUES (9999, 'LOGIN_FAILED', 'Low', 'bad fk', SYSUTCDATETIME());
    PRINT 'FK test: FAIL (accepted)';
END TRY
BEGIN CATCH PRINT 'FK test: PASS (rejected)'; END CATCH;

-- FK: log source for a non-existent client must fail
BEGIN TRY
    INSERT INTO LogSource (ClientID, SourceName, SourceType) VALUES (9999, 'bad client', 'Server');
    PRINT 'LogSource FK test: FAIL (accepted)';
END TRY
BEGIN CATCH PRINT 'LogSource FK test: PASS (rejected)'; END CATCH;

-- FK: incident with a non-existent client, rule or analyst must each fail
BEGIN TRY
    INSERT INTO Incident (ClientID, RuleID, Severity, RaisedAt, AssignedAnalystID)
    VALUES (9999, 1, 'High', SYSUTCDATETIME(), NULL);
    PRINT 'Incident client FK test: FAIL (accepted)';
END TRY
BEGIN CATCH PRINT 'Incident client FK test: PASS (rejected)'; END CATCH;

BEGIN TRY
    INSERT INTO Incident (ClientID, RuleID, Severity, RaisedAt, AssignedAnalystID)
    VALUES (1, 9999, 'High', SYSUTCDATETIME(), NULL);
    PRINT 'Incident rule FK test: FAIL (accepted)';
END TRY
BEGIN CATCH PRINT 'Incident rule FK test: PASS (rejected)'; END CATCH;

BEGIN TRY
    INSERT INTO Incident (ClientID, RuleID, Severity, RaisedAt, AssignedAnalystID)
    VALUES (1, 1, 'High', SYSUTCDATETIME(), 9999);
    PRINT 'Incident analyst FK test: FAIL (accepted)';
END TRY
BEGIN CATCH PRINT 'Incident analyst FK test: PASS (rejected)'; END CATCH;

-- CHECK: invalid severity must fail
BEGIN TRY
    INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt)
    VALUES (1, 'LOGIN_FAILED', 'Extreme', 'bad severity', SYSUTCDATETIME());
    PRINT 'CHECK test: FAIL (accepted)';
END TRY
BEGIN CATCH PRINT 'CHECK test: PASS (rejected)'; END CATCH;

-- DEFAULT: Status should become 'Active' when omitted (rolled back afterwards)
BEGIN TRAN;
    INSERT INTO LogSource (ClientID, SourceName, SourceType) VALUES (1, 'Default test source', 'Server');
    SELECT SourceName, Status AS ShouldBeActive FROM LogSource WHERE SourceName = 'Default test source';
ROLLBACK TRAN;

-- Valid insert (rolled back afterwards) should succeed
BEGIN TRAN;
    INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt)
    VALUES (1, 'LOGIN_FAILED', 'Low', 'valid row', SYSUTCDATETIME());
    PRINT 'Valid insert test: PASS (accepted)';
ROLLBACK TRAN;
GO
