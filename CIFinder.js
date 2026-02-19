/**
 * CIFinder - Example usage of CIFinderUtils
 *
 * This is just a reference for how to call the three primitives.
 * Wire them together however you need.
 */

var utils = new CIFinderUtils();

// 1. Extract potential CI names from text
var candidates = utils.lookupCandidateCI('Server USEAST-DMZ-WEB01 is unreachable and DB02.corp.acme.com is not responding');
gs.info('Candidates: ' + JSON.stringify(candidates));
// → ["USEAST-DMZ-WEB01", "DB02.corp.acme.com", "DMZ-WEB01", "USEAST-DMZ", "DB02"]

// 2. Check if any of them exist in the CMDB
for (var i = 0; i < candidates.length; i++) {
    var ciSysId = utils.findCI(candidates[i]);
    if (ciSysId) {
        gs.info('Found CI: ' + candidates[i] + ' → ' + ciSysId);

        // 3. Link it to an incident
        var taskSysId = 'YOUR_INCIDENT_SYS_ID';
        utils.createAffectedCI(ciSysId, taskSysId);
    }
}
