/**
 * CIFinderUtils - Script Include
 *
 *   lookupCandidateCI(text)                - Extract potential CI names from a string
 *   findCI(ciName)                         - Look up a CI by name, return sys_id or null
 *   createAffectedCI(ciSysId, taskSysId)   - Create a task_ci record
 */

var CIFinderUtils = Class.create();
CIFinderUtils.prototype = {

    MIN_LENGTH: 6,

    initialize: function() {},

    /**
     * Accept a string, run all extractors, return deduplicated array of
     * strings that could be CI names.
     *
     * @param {string} text - A sentence, description, or any free text
     * @returns {string[]} - Potential CI name strings
     */
    lookupCandidateCI: function(text) {
        var clean = this._clean(text);
        if (!clean) return [];

        var all = [];
        var extractors = this._extractors;
        var minLen = this.MIN_LENGTH;

        for (var name in extractors) {
            if (extractors.hasOwnProperty(name)) {
                try {
                    var found = extractors[name](clean, minLen);
                    if (found && found.length > 0) {
                        all = all.concat(found);
                    }
                } catch (e) {
                    // skip broken extractor
                }
            }
        }

        // Deduplicate case-insensitive
        var seen = {};
        var results = [];
        for (var i = 0; i < all.length; i++) {
            var val = all[i].trim();
            if (val.length < minLen) continue;
            var key = val.toLowerCase();
            if (!seen[key]) {
                seen[key] = true;
                results.push(val);
            }
        }

        return results;
    },

    /**
     * Accept a CI name string, query cmdb_ci for an exact match.
     *
     * @param {string} ciName - The CI name to look up
     * @returns {string|null} - sys_id if found, null otherwise
     */
    findCI: function(ciName) {
        if (!ciName) return null;

        var gr = new GlideRecord('cmdb_ci');
        gr.addQuery('name', ciName);
        gr.setLimit(1);
        gr.query();

        if (gr.next()) {
            return gr.getUniqueValue();
        }

        return null;
    },

    /**
     * Create a task_ci (Affected CI) record.
     * Skips if the relationship already exists.
     *
     * @param {string} ciSysId   - sys_id of the CI
     * @param {string} taskSysId - sys_id of the task (incident, change, etc.)
     * @returns {string|null} - sys_id of the task_ci record, or null on failure
     */
    createAffectedCI: function(ciSysId, taskSysId) {
        if (!ciSysId || !taskSysId) return null;

        // Check for existing
        var existing = new GlideRecord('task_ci');
        existing.addQuery('task', taskSysId);
        existing.addQuery('ci_item', ciSysId);
        existing.setLimit(1);
        existing.query();
        if (existing.next()) {
            return existing.getUniqueValue();
        }

        var gr = new GlideRecord('task_ci');
        gr.initialize();
        gr.setValue('task', taskSysId);
        gr.setValue('ci_item', ciSysId);
        return gr.insert();
    },

    // ══════════════════════════════════════════════════════════════════
    //  EXTRACTORS — each returns string[] of potential CI names
    //  Boundary: (?:^|\s) before, (?=\s|$) after — keeps dashes/dots intact
    // ══════════════════════════════════════════════════════════════════

    _extractors: {

        // PRODWEB01, APPSRV042, SRV2DB01
        hostname: function(text, min) {
            return _ex(/(?:^|\s)([A-Za-z][A-Za-z0-9]*\d+)(?=\s|$)/g, text, min);
        },

        // server01.corp.example.com, db02.us-east.internal
        fqdn: function(text, min) {
            return _ex(/(?:^|\s)([A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?=\s|$)/g, text, min);
        },

        // US-EAST-WEB01, DMZ-PROXY-01, at least one dash
        dashedName: function(text, min) {
            return _ex(/(?:^|\s)([A-Za-z0-9]+-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)(?=\s|$)/g, text, min);
        },

        // 10.0.1.50, 192.168.1.1
        ipAddress: function(text, min) {
            return _ex(/(?:^|\s)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?=\s|$)/g, text, min);
        },

        // USEAST-WEB01, EU-WEST-DB02, APAC-APP03
        regionPrefixed: function(text, min) {
            var r = 'US|USEAST|USWEST|USCENT|EU|EUWEST|EUCENTRAL|EUNORTH|APAC|ASIAPAC|NAM|LATAM|EMEA|ANZ|SEA|MEA|MENA|JP|IN|AU|UK|DE|FR|BR|CA|CN|KR|SG';
            return _ex(new RegExp('(?:^|\\s)((?:' + r + ')[- ]?[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])(?=\\s|$)', 'gi'), text, min);
        },

        // DMZ-WEB01, PCI-DB02, INT-APP03
        zonePrefixed: function(text, min) {
            var z = 'DMZ|PCI|PCIDSS|INT|INTERNAL|EXT|EXTERNAL|SECURE|SEC|TRUSTED|UNTRUSTED|MGMT|MANAGEMENT|RESTRICTED|PUBLIC|PRIVATE|CORP|CORE|EDGE|PERIM|PERIMETER';
            return _ex(new RegExp('(?:^|\\s)((?:' + z + ')[- ][A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])(?=\\s|$)', 'gi'), text, min);
        },

        // WEB01, DB03, PROXY01, MAIL01 — function code + digits
        functionPrefixed: function(text, min) {
            var f = 'WEB|APP|APPL|DB|DBS|SQL|ORA|MAIL|MX|SMTP|DNS|DHCP|LDAP|AD|DC|FTP|SFTP|NFS|SAN|NAS|PROXY|PRX|FW|WAF|LB|VIP|HAP|NGX|IIS|CACHE|CDN|MQ|MSG|KAFKA|REDIS|MONGO|ELASTIC|ES|LOG|MON|NAGIOS|SCOM|SPLUNK|SIEM|JUMP|BASTION|CITRIX|VDI|RDS|TERM|PRINT|FILE|BACKUP|BKP|RPT|ETL|BATCH|SCHED|CRON|API|GW|GATEWAY|CI|CD|JENKINS|GIT|SVN|ANSIBLE|PUPPET|CHEF|DOCKER|KUBE|K8S|VM|ESX|VCENTER|HV|HYPERV';
            return _ex(new RegExp('(?:^|\\s)((?:' + f + ')\\d{1,4}[A-Za-z]?)(?=\\s|$)', 'gi'), text, min);
        },

        // PROD-WEBSRV-01, function keyword inside a dashed token
        functionInCompound: function(text, min) {
            var f = 'WEB|APP|DB|SQL|MAIL|DNS|PROXY|FW|LB|CACHE|MQ|LOG|MON|API|GW|FILE|BACKUP|SRV|SVR|SERVER|HOST|NODE|CLUST|CLUSTER|INST|INSTANCE';
            var raw = _ex(new RegExp('(?:^|\\s)([A-Za-z0-9]*(?:' + f + ')[A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)(?=\\s|$)', 'gi'), text, min);
            return raw.filter(function(m) {
                return m.indexOf('-') !== -1 || /[A-Za-z].*\d/.test(m);
            });
        },

        // PROD-WEBSRV01, DEV-DB02, UAT-APP03
        envTagged: function(text, min) {
            var e = 'PROD|PRD|PRODUCTION|STG|STAGE|STAGING|DEV|DEVELOP|DEVELOPMENT|UAT|QA|TEST|TST|DR|PREPROD|PPE|PERF|SBX|SANDBOX|LAB';
            return _ex(new RegExp('(?:^|\\s)((?:' + e + ')[- ][A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])(?=\\s|$)', 'gi'), text, min);
        },

        // 3+ dashed segments: US-EAST-DMZ-WEB01
        multiSegment: function(text, min) {
            return _ex(/(?:^|\s)([A-Za-z0-9]+-[A-Za-z0-9]+-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)(?=\s|$)/g, text, min);
        },

        // Letters then digits: SERVER01, V7ENGINE
        alphanum: function(text, min) {
            var r1 = _ex(/(?:^|\s)([A-Za-z]+\d+[A-Za-z0-9]*)(?=\s|$)/g, text, min);
            var r2 = _ex(/(?:^|\s)(\d+[A-Za-z]+[A-Za-z0-9]*)(?=\s|$)/g, text, min);
            return r1.concat(r2);
        },

        // WEBSRV, APPSRV — all uppercase 6+ chars
        allCaps: function(text, min) {
            return _ex(/(?:^|\s)([A-Z][A-Z0-9]{5,})(?=\s|$)/g, text, min);
        },

        // server01.internal — dotted but not a version number
        dottedName: function(text, min) {
            var r = _ex(/(?:^|\s)([A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9][A-Za-z0-9.-]*)(?=\s|$)/g, text, min);
            return r.filter(function(m) {
                return !/^\d+\.\d+/.test(m) && !/^v\d/i.test(m);
            });
        },

        // DBCLUST01, WEBHA02
        clusterName: function(text, min) {
            return _ex(/(?:^|\s)([A-Za-z]*(?:CLUST|CLUSTER|CLSTR|HA|AAG|DAG|RAC|VIP|FARM|POOL)[A-Za-z0-9]*)(?=\s|$)/gi, text, min);
        },

        // OracleServiceORCL, ApacheTomcat
        serviceName: function(text, min) {
            return _ex(/(?:^|\s)((?:Oracle|Microsoft|IBM|SAP|Apache|Tomcat|Nginx|IIS|SQL|MySQL|Postgres|Redis|Mongo|Elastic|Kafka|Rabbit|Active|Exchange|Share)[A-Za-z0-9]{2,})(?=\s|$)/gi, text, min);
        },

        // 10.0.1.0/24
        cidr: function(text, min) {
            return _ex(/(?:^|\s)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})(?=\s|$)/g, text, min);
        },

        // 00:1A:2B:3C:4D:5E
        macAddress: function(text, min) {
            return _ex(/(?:^|\s)((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})(?=\s|$)/g, text, min);
        },

        // i-0abcdef1234, vol-0abc123, sg-12345678
        cloudResource: function(text, min) {
            return _ex(/(?:^|\s)((?:i|vol|sg|vpc|subnet|igw|rtb|eni|snap|ami|rg)-[a-z0-9]{6,})(?=\s|$)/gi, text, min);
        }
    },

    /**
     * Strip HTML, emails, URLs, noise punctuation from raw text.
     */
    _clean: function(text) {
        if (!text) return '';
        var s = String(text);
        s = s.replace(/<[^>]+>/g, ' ');
        s = s.replace(/&amp;/g, '&');
        s = s.replace(/&lt;/g, '<');
        s = s.replace(/&gt;/g, '>');
        s = s.replace(/&nbsp;/g, ' ');
        s = s.replace(/&quot;/g, '"');
        s = s.replace(/&#\d+;/g, ' ');
        s = s.replace(/[\w.+-]+@[\w.-]+\.\w+/g, ' ');
        s = s.replace(/https?:\/\/[^\s]+/g, ' ');
        s = s.replace(/[,;!?()\[\]{}"'`~#$%^&*=+<>\\|\/]/g, ' ');
        s = s.replace(/\s+/g, ' ').trim();
        return s;
    },

    type: 'CIFinderUtils'
};

/** Extract all group-1 matches from a regex */
function _ex(re, text, min) {
    var out = [];
    var m;
    while ((m = re.exec(text)) !== null) {
        if (m[1] && m[1].length >= min) out.push(m[1]);
    }
    return out;
}
