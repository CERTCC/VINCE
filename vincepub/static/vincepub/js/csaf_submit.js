$(function() {
    /* $(document).foundation(); */
    $('[data-tabs]').on('change.zf.tabs', function(_, _, t) {
	if(t && t.attr('id') == 'csaf')
	    to_csaf();
	else
	    from_csaf();
    });
    let editor = ace.edit('mjsoneditor');
    editor.setTheme("ace/theme/xcode");
    editor.session.setMode("ace/mode/json");
    editor.session.setUseWrapMode(true);
    editor.setValue("{}");
    function simpleCopy(original) {
	return JSON.parse(JSON.stringify(original));
    }
    function to_csaf() {
	try {
	    let csaf = generate_csaf_vulform();
	    if(csaf)
		editor.setValue(JSON.stringify(csaf,null,2),-1);
	} catch(e) {
	    editor.setValue("{}");
	    console.log(e);
	}
    }
    function from_csaf() {
	try {
	    let csaf = JSON.parse(editor.getValue());
	    if(typeof(csaf) == "object" && csaf.document)
		populate_vulform_from_csaf(csaf);
	} catch(e) {
	    console.warn("The CSAF JSON view does not contain valid JSON", e);
	}
    }

    function validUrl(u) {
	try {
	    new URL(u);
	    return true;
	} catch {
	    return false;
	}
    }

    function ensureUrlOrDataUri(val) {
	if (typeof val !== 'string' || !val.trim()) return "about:none";
	if (validUrl(val)) return val;

	const dataUri = 'data:text/plain,' + encodeURIComponent(val);
	return validUrl(dataUri) ? dataUri : "about:none";
    }

    function restoreFromUrlOrDataUri(val) {
	if (typeof val !== 'string' || val === "about:none") {
            return "";
	}
	const prefix = "data:text/plain,";
	if (val.startsWith(prefix)) {
            const encoded = val.slice(prefix.length);
            try {
		return decodeURIComponent(encoded);
            } catch {
		return encoded;
            }
	}
	return val;
    }
    function set_ssvc(obj, selections, value) {
	/* SSVC set selections to match requirement */
	let keys = Object.keys(selections);
	let mvIndex = obj.selections.findIndex(
	    x => keys.every(k => selections[k] == x[k])
	);
	if (mvIndex > -1) {
	    obj.selections[mvIndex].values =
		obj.selections[mvIndex].values.filter(x => x.key === value);
	}
    }

    function get_ssvc(obj, selections, value) {
	/* Get matching SSVC metric values array or return true if optional value is being sent as well */
	let keys = Object.keys(selections);
	let mvIndex = obj.selections.findIndex(
	    x => keys.every(k => selections[k] === x[k])
	);
	if (mvIndex === -1)
	    return false;
	let values = obj.selections[mvIndex].values;
	if (typeof value !== "undefined") {
	    return values.some(x => x.key === value);
	}
	return values;
    }

    function generate_csaf_vulform() {
	const now = new Date();

	const rand_vrf_tag = Math.random().toString(36).substring(2, 6).toUpperCase();
	const vrf_string = "VRF-" + rand_vrf_tag + "-" +
	      now.getFullYear() +
	      String(now.getMonth() + 1).padStart(2, '0') +
	      String(now.getDate()).padStart(2, '0') +  "-01";
	let ndate = now.toISOString();
	let csaf = {
	    "$schema": "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json",
	    "document": {
		"acknowledgments": [
		    {
			"names": [
			    "Discoverer"
			],
			"organization": "Discoverer Organization"
		    }
		],
		"aggregate_severity": { "text": "Important"},
		"category": "csaf_vulnerability_report",
		"csaf_version": "2.1",
		"distribution": {
		    "tlp": {
			"label": "AMBER",
			"url": "https://www.first.org/tlp/"
		    }
		},
		"involvement": {
		    "actions": [
			{
			    "acting_entity_refs": [
				"EID-0001"
			    ],
			    "action_id": "ACN-1",
			    "category": "notification",
			    "date": ndate,
			    "dl_vuln_ids": [
				"VULN-" + vrf_string
			    ],
			    "product_ids": [
				"CSAFPID-0001"
			    ],
			    "receiving_entity_refs": [
				"EID-0002"
			    ],
			    "status": "attempted",
			    "summary": "The discoverer sent a detailed report regarding the vulnerability for Product version 1.0.0 to Example Vendor"
			}
		    ],
		    "entities": [
			{
			    "category": "discoverer",
			    "contact": {
				"email": "researcher@example.com",
				"public_openpgp_key_url": "https://example.com/researcher.asc"
			    },
			    "entity_id": "EID-0001",
			    "name": "Jane Researcher"
			},
			{
			    "category": "vendor",
			    "entity_id": "EID-0002",
			    "name": "Example Vendor"
			}
		    ]
		},
		"lang": "en",
		"license_expression": "MIT",
		"notes": [
		    {
			"category": "general",
			"text": "Generated from the CERT/CC legacy vulnerability reporting form as a limited, lossy CSAF 2.1 Profile 9 mapping.",
			"title": "Legacy Form Mapping"
		    }
		],
		"publisher": {
		    "category": "discoverer",
		    "issuing_authority": "Disoverer Organization",
		    "name": "Discoverer",
		    "namespace": "mailto:discoverer@example.com"
		},
		"title": "Vulnerability Reporting Form",
		"tracking": {
		    "current_release_date": ndate,
		    "generator": {
			"date": ndate,
			"engine": {
			    "name": "VINCE",
			    "version": "4.0.5"
			}
		    },
		    "id": vrf_string,
		    "initial_release_date": ndate,
		    "revision_history": [
			{
			    "date": ndate,
			    "number": "1.0.0",
			    "summary": "Submitted on " + ndate
			}
		    ],
		    "status": "final",
		    "version": "1.0.0"
		}
	    },
	    "product_tree": {
		"branches": [
		    {
			"branches": [
			    {
				"branches": [
				    {
					"category": "product_version",
					"name": "1.0.0",
					"product": {
					    "name": "Example Vendor product 1.0.0",
					    "product_id": "CSAFPID-0001",
					    "product_identification_helper": {
						"purls": [
						    "pkg:generic/example-vendor/example-product@1.0.0"
						]
					    }
					}
				    }
				],
				"category": "product_name",
				"name": "product"
			    }
			],
			"category": "vendor",
			"name": "Example Vendor"
		    }
		]
	    },
	    "vulnerabilities": [
		{
		    "dl_vuln_id": "VULN-" + vrf_string,
		    "ids": [
			{
			    "system_name": "discoverer-private-autogen",
			    "text": vrf_string
			}
		    ],
		    "metrics": [
			{
			    "content": {
				"ssvc_v2": {
				    "schemaVersion": "2.0.0",
				    "selections": [
					{
					    "key": "E",
					    "name": "Exploitation",
					    "namespace": "ssvc",
					    "values": [
						{
						    "key": "A",
						    "name": "Active"
						},
						{
						    "key": "N",
						    "name": "None"
						},
						{
						    "key": "P",
						    "name": "Public PoC"
						}
					    ],
					    "version": "1.1.0"
					},
					{
					    "key": "RP",
					    "name": "Report Public",
					    "namespace": "ssvc",
					    "values": [
						{
						    "key": "Y",
						    "name": "Yes"
						},
						{
						    "key": "N",
						    "name": "No"
						}
					    ],
					    "version": "1.0.0"
					},
					{
					    "key": "SCON",
					    "name": "Supplier Contacted",
					    "namespace": "ssvc",
					    "values": [
						{
						    "key": "N",
						    "name": "No"
						},
						{
						    "key": "Y",
						    "name": "Yes"
						}
					    ],
					    "version": "1.0.0"
					},
					{
					    "key": "SC",
					    "name": "Supplier Cardinality",
					    "namespace": "ssvc",
					    "values": [
						{
						    "key": "O",
						    "name": "One"
						},
						{
						    "key": "M",
						    "name": "Multiple"
						}
					    ],
					    "version": "1.0.0"
					}
				    ],
				    "timestamp": ndate
				}
			    },
			    "products": [
				"CSAFPID-0001"
			    ]
			}
		    ],
		    "notes": [
			{
			    "category": "summary",
			    "text": "what is vulnerabiity",
			    "title": "Vulnerability Summary"
			},
			{
			    "audience": "coordinator",
			    "category": "other",
			    "text": "how",
			    "title": "Vulnerability Discovery Method"
			}
		    ],
		    "product_status": {
			"known_affected": [
			    "CSAFPID-0001"
			]
		    },
		    "references": [
			{
			    "category": "external",
			    "summary": "Publicly Known References",
			    "url": "https://www.google.com"
			},
			{
			    "category": "external",
			    "summary": "Publicly Exploited References",
			    "url": "https://www.google.com"
			}
		    ],
		    "threats": [
			{
			    "category": "exploit_status",
			    "details": "exploit"
			},
			{
			    "category": "impact",
			    "details": "impact"
			}
		    ],
		    "title": "what is vulnerabiity"
		}
	    ],
	    "x_extensions": [
		{
		    "$schema": "https://kb.cert.org/schema/csaf/csaf_2.1_root_extension_schema_1.0.1.json",
		    "category": "supplementary",
		    "content": {
			"ai_ml_system": true,
			"ics_impact": false,
			"share_contact_with_vendor": true
		    },
		    "critical": false
		}
	    ]
	}

	function truncateString(str, maxLength) {
	    if(!maxLength)
		maxLength = 100;
	    if (str.length <= maxLength) return str;
	    let truncated = str.slice(0, maxLength);
	    const lastSpaceIndex = truncated.lastIndexOf(' ');
	    const lastDotIndex = truncated.lastIndexOf('.');
	    const lastValidIndex = Math.max(lastSpaceIndex, lastDotIndex);
	    if (lastValidIndex > 0) {
		truncated = truncated.substring(0, lastValidIndex);
	    }
	    return truncated.replace(/[. ]+$/, '') + '...';
	}

	const vulform = Object.fromEntries(
	    $('#vulform').serializeArray().map(item => [item.name, item.value])
	);
	const why_no_attempt = {1: "I have not attempted to contact any vendors",
				2: "I have been unable to find contact information for a vendor",
				3: vulform.please_explain};

	csaf.document.involvement.entities[0].name = vulform.contact_name || "Anonymous Reporter";
	csaf.document.involvement.entities[1].name = vulform.vendor_name || "Unknown Vendor";

	if(String(vulform["comm_attempt"]) == "False") {
	    csaf.document.involvement.actions[0].status = "deferred";
	    csaf.document.involvement.actions[0].summary = why_no_attempt[vulform.why_no_attempt];
	    csaf.document.involvement.actions[0].date = ndate;
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "SCON", namespace: "ssvc", version: "1.0.0"}, "N");
	}else {
	    csaf.document.involvement.actions[0].status  = "attempted";
	    csaf.document.involvement.actions[0].summary =  vulform.vendor_communication || "The discoverer attempted to contact the vendor.";
	    const firstContact = new Date(vulform.first_contact);
	    csaf.document.involvement.actions[0].date = Number.isNaN(firstContact.getTime()) ? ndate : firstContact.toISOString();
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "SCON", namespace: "ssvc", version: "1.0.0"}, "Y");
	}
	let product_array = ["CSAFPID-0001"];
	csaf.product_tree = {"branches": [{}]};
	csaf.product_tree.branches[0].name = vulform.vendor_name || "Unknown Vendor";
	csaf.product_tree.branches[0].category = "vendor";
	csaf.product_tree.branches[0].branches = [{}];
	csaf.product_tree.branches[0].branches[0].category = "product_name";
	csaf.product_tree.branches[0].branches[0].name = vulform.product_name;
	csaf.product_tree.branches[0].branches[0].branches = [{}];
	csaf.product_tree.branches[0].branches[0].branches[0].category = "product_version";
	csaf.product_tree.branches[0].branches[0].branches[0].name = vulform.product_version;
	const purl = "pkg:generic/" + encodeURIComponent(vulform.vendor_name) + "/" +
	      encodeURIComponent(vulform.product_name) + "@" + encodeURIComponent(vulform.product_version);
	let product_id = {"name": (vulform.vendor_name || "Unknown Vendor") + " " + vulform.product_name
			  + " " + vulform.product_version,
			  "product_id": "CSAFPID-0001",
			  "product_identification_helper": {
			      "purls": [
				  purl
			      ]
			  }
			 }
	csaf.product_tree.branches[0].branches[0].branches[0].product = product_id;
	if(vulform.multiplevendors == "True") {
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "SC", namespace: "ssvc", version: "1.0.0"}, "M");
	    let othervendors = (vulform.other_vendors || "").split(/\r?\n|,/).map(v => v.trim()).filter(Boolean);
	    /*Assume exactly same product name and product version is impacted
	      for all the vendors */
	    othervendors.forEach(function(vendor, i) {
		csaf.product_tree.branches.push({});
		let tbranch = csaf.product_tree.branches.at(-1);
		let pid = "CSAFPID-" + String(i + 2).padStart(4, "0");
		tbranch.name = vendor;
		tbranch.category = "vendor";
		tbranch.branches = simpleCopy(csaf.product_tree.branches[0].branches);
		tbranch.branches[0].branches[0].product.product_id = pid;
		tbranch.branches[0].branches[0].product.name = vendor + " " + vulform.product_name + " " + vulform.product_version;
		const purl = "pkg:generic/" + encodeURIComponent(vendor) + "/" +
		      encodeURIComponent(vulform.product_name) + "@" + encodeURIComponent(vulform.product_version);
		tbranch.branches[0].branches[0].product.product_identification_helper = {"purls": [purl] };
		product_array.push(pid);
	    });
	} else {
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "SC", namespace: "ssvc", version: "1.0.0"}, "O");
	}
	csaf.vulnerabilities[0].product_status = {"known_affected": product_array};
	csaf.vulnerabilities[0].remediations = [{"category": "none_available",
						 "details": "No remediations is currently availabe.",
						 "product_ids":  product_array }];
	/* The form captures contact details only for the primary vendor. */
	csaf.document.involvement.actions[0].product_ids = ["CSAFPID-0001"];
	csaf.vulnerabilities[0].metrics[0].products = product_array;
	if(vulform.ics_impact == "on") {
	    csaf.x_extensions[0].content.ics_impact = true;
	} else {
	    csaf.x_extensions[0].content.ics_impact = false;
	}
	if(vulform.ai_ml_system == "on") {
	    csaf.x_extensions[0].content.ai_ml_system = true;
	} else {
	    csaf.x_extensions[0].content.ai_ml_system = false;
	}
	let vul_title = truncateString(vulform.vul_description, 100);
	csaf.document.title = "Vulnerability Reporting Form";
	/* Profile 9 requires the summary note below; this title is a concise aid. */
	csaf.vulnerabilities[0].title = vul_title;
	csaf.vulnerabilities[0].notes[0].text = vulform.vul_description;
	csaf.vulnerabilities[0].notes[0].category = "summary";
	csaf.vulnerabilities[0].notes[1].text = vulform.vul_discovery;
	csaf.vulnerabilities[0].notes[1].audience = "coordinator";
        csaf.vulnerabilities[0].notes[1].category =  "other";
        csaf.vulnerabilities[0].notes[1].title = "Vulnerability Discovery Method";
	csaf.vulnerabilities[0].threats = [{},{}];
	csaf.vulnerabilities[0].threats[0].category =  "exploit_status";
	csaf.vulnerabilities[0].threats[0].details = vulform.vul_exploit ;
	csaf.vulnerabilities[0].threats[1].category =  "impact";
	csaf.vulnerabilities[0].threats[1].details = vulform.vul_impact;
	delete csaf.vulnerabilities[0].references;
	if(vulform.vul_public == "True") {
	    csaf.vulnerabilities[0].references = [];
	    let urls = (vulform.public_references || "").split(/\r?\n/).filter(Boolean);
	    if(urls.length) {
		urls.forEach(function(url) {
		    try {
			new URL(url)
		    } catch(e) {
			alert("Invalid URL Ignored " + url);
			return;
		    }	
		    csaf.vulnerabilities[0].references.push({"category": "external",
							     "summary": "Publicly Known References",
							     "url": url});
		});
	    }
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "RP", namespace: "ssvc", version: "1.0.0"}, "Y");
	} else {
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "RP", namespace: "ssvc", version: "1.0.0"}, "N");
	}
	if(vulform.vul_exploited == "True") {
	    if(!csaf.vulnerabilities[0].references)
		csaf.vulnerabilities[0].references = [];
	    let urls = (vulform.exploit_references || "").split(/\r?\n/).filter(Boolean);
	    if(urls.length) {
		urls.forEach(function(url) {
		    try {
			new URL(url)
		    } catch(e) {
			alert("Invalid URL Ignored " + url);
			return;
		    }
		    csaf.vulnerabilities[0].references.push({"category": "external",
							     "summary": "Publicly Exploited References",
							     "url": url})
		});
	    }
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "E", namespace: "ssvc", version: "1.1.0"}, "A");
	} else {
	    set_ssvc(csaf.vulnerabilities[0].metrics[0].content.ssvc_v2,{key: "E", namespace: "ssvc", version: "1.1.0"}, "N");
	}
	if(vulform.vul_disclose == "True") {
	    /* The legacy form collects a plan, but not a planned disclosure date.
	       Preserve the prose without inventing a dated involvement action. */
	    csaf.vulnerabilities[0].notes.push({
		"audience": "coordinator",
		"category": "other",
		"title": "Public Disclosure Plans",
		"text": vulform.disclosure_plans || "The reporter plans to disclose the vulnerability publicly."
	    });
	}
	csaf.document.publisher.name = vulform.contact_name || "Anonymous Reporter";

	if(vulform.contact_org)
	    csaf.document.publisher.issuing_authority = vulform.contact_org;
	else
	    delete csaf.document.publisher.issuing_authority;

	csaf.document.publisher.namespace = vulform.contact_email ?
	    "mailto:" + vulform.contact_email : "https://kb.cert.org/vuls/vulcoordrequest/";

	if(vulform.contact_email)
	    csaf.document.involvement.entities[0].contact.email = vulform.contact_email;
	else
	    delete csaf.document.involvement.entities[0].contact;

	if(vulform.share_release == "True") {
	    csaf.x_extensions[0].content.share_contact_with_vendor = true;
	} else {
	    csaf.x_extensions[0].content.share_contact_with_vendor = false;
	}
	if(vulform.credit_release == "True") {
	    csaf.document.acknowledgments = [{names:[]}];
	    csaf.document.acknowledgments[0].names[0] = vulform.contact_name ||
		"Anonymous Reporter";
	    if(vulform.contact_org)
		csaf.document.acknowledgments[0].organization = vulform.contact_org;
	} else {
	    csaf.document.acknowledgments = [{"names": ["Anonymous"],
					      "organization": "Anonymous"}];
	}
	if(vulform.tracking) {
	    csaf.x_extensions[0].content.Tracking_IDs = vulform.tracking;
	} else {
	    delete csaf.x_extensions[0].content.Tracking_IDs;
	}
	
	if(vulform.comments) {
	    csaf.x_extensions[0].content.private_comments = vulform.comments;
	} else {
	    delete csaf.x_extensions[0].content.private_comments;
	}

	if(vulform.reporter_pgp && vulform.contact_email) 
	    csaf.document.involvement.entities[0].contact.public_openpgp_key_url = ensureUrlOrDataUri(vulform.reporter_pgp);
	else 
	    delete csaf.document.involvement.entities[0].contact.public_openpgp_key_url;

	if((!csaf.vulnerabilities[0].references) || (Array.isArray(csaf.vulnerabilities[0].references) &&
						     csaf.vulnerabilities[0].references.length === 0))
	    csaf.vulnerabilities[0].references = [{"category": "external", "summary": "No references provided", "url": "about:none"}];
	return csaf;
    }

    function populate_vulform_from_csaf(csafInput) {
	const csaf = (typeof csafInput === "string") ? JSON.parse(csafInput) : csafInput;
	const $form = $("#vulform");

	function setField(name, value, options = {}) {
	    const $els = $form.find('[name="' + name+ '"]');
	    if (!$els.length) return;

	    const normalized = (value === undefined || value === null) ? "" : String(value);
	    const trigger = options.trigger !== false;

	    if ($els.first().attr("type") === "radio") {
		$els.prop("checked", false);
		const $target = $els.filter('[value="' + normalized + '"]');
		if ($target.length) {
		    $target.prop("checked", true);
		    if (trigger) $target.trigger("change");
		}
		return;
	    }

	    if ($els.first().attr("type") === "checkbox") {
		if ($els.length === 1) {
		    const checked = normalized === "on" || normalized === "true" || normalized === "True" || normalized === "1";
		    $els.prop("checked", checked);
		    if (trigger) $els.trigger("change");
		} else {
		    $els.each(function () {
			const shouldCheck = Array.isArray(value) && value.map(String).includes($(this).val());
			$(this).prop("checked", shouldCheck);
			if (trigger) $(this).trigger("change");
		    });
		}
		return;
	    }

	    $els.val(normalized);
	    if (trigger) $els.trigger("change");
	}

	function get(obj, path, fallback = undefined) {
	    try {
		return path.split(".").reduce((acc, k) => (acc == null ? undefined : acc[k]), obj) ?? fallback;
	    } catch {
		return fallback;
	    }
	}

	function toDateInputValue(iso) {
	    if (!iso) return "";
	    const d = new Date(iso);
	    if (Number.isNaN(d.getTime())) return "";
	    return d.toISOString().slice(0, 10);
	}

	const vuln = get(csaf, "vulnerabilities.0", {});
	let productBranches = get(csaf, "product_tree.branches", []);
	const vendorBranch = get(productBranches, "0", {});
	const productBranch = get(vendorBranch, "branches.0", {});
	const versionBranch = get(productBranch, "branches.0", {});
	const xext = (csaf.x_extensions || [])[0] || {};
	const xcontent = xext.content || {};

	setField("contact_name", get(csaf, "document.publisher.name", ""));
	setField("contact_org", get(csaf, "document.publisher.issuing_authority", ""));
	const namespace = get(csaf, "document.publisher.namespace", "");
	setField("contact_email", namespace.startsWith("mailto:") ? namespace.slice(7) : "");
	setField("vendor_name", get(vendorBranch, "name", ""));
	setField("product_name", get(productBranch, "name", ""));
	setField("product_version", get(versionBranch, "name", ""));

	const descriptionNote = (vuln.notes || []).find(n => n.category === "summary" && n.title === "Vulnerability Summary") || {};
	const discoveryNote = (vuln.notes || []).find(n => n.category === "other" && n.title === "Vulnerability Discovery Method")
	      || (vuln.notes || [])[1] || {};
	setField("vul_description", descriptionNote.text || get(vuln, "title", ""));
	setField("vul_discovery", discoveryNote.text || "");
	const exploitThreat = (vuln.threats || []).find(t => t.category === "exploit_status") || {};
	const impactThreat = (vuln.threats || []).find(t => t.category === "impact") || {};
	setField("vul_exploit", exploitThreat.details || "");
	setField("vul_impact", impactThreat.details || "");
	const involvement0 = get(csaf, "document.involvement.actions.0", {});
	const ssvc_v2 = get(csaf, "vulnerabilities.0.metrics.0.content.ssvc_v2", {selections:[]});
	const commAttempt = get_ssvc(ssvc_v2,{key: "SCON", namespace: "ssvc", version: "1.0.0"}, "Y") ||
	      ["attempted", "completed", "in_progress"].includes(involvement0.status);
	setField("comm_attempt", commAttempt === true ? "True" : "False");

	if (commAttempt) {
	    setField("vendor_communication", involvement0.summary || "");
	    setField("first_contact", toDateInputValue(involvement0.date));
	} else {
	    const summary = involvement0.summary || "";
	    if (summary === "I have not attempted to contact any vendors") {
		setField("why_no_attempt", "1");
		setField("please_explain", "");
	    } else if (summary === "I have been unable to find contact information for a vendor") {
		setField("why_no_attempt", "2");
		setField("please_explain", "");
	    } else {
		setField("why_no_attempt", "3");
		setField("please_explain", summary);
	    }
	}

	const disclosureNote = (vuln.notes || []).find(n => n.category === "other" && n.title === "Public Disclosure Plans") || {};
	const hasDisclosure = (disclosureNote.text || "").trim() !== "";
	setField("vul_disclose", hasDisclosure ? "True" : "False");
	if (hasDisclosure) setField("disclosure_plans", disclosureNote.text || "");

	const refs = vuln.references || [];
	const publicRefs = refs
	      .filter(r => (r.summary || "").toLowerCase().includes("publicly known"))
	      .map(r => r.url)
	      .filter(Boolean);

	const exploitRefs = refs
	      .filter(r => (r.summary || "").toLowerCase().includes("publicly exploited"))
	      .map(r => r.url)
	      .filter(Boolean);

	const vulPublic = get_ssvc(ssvc_v2,{key: "RP", namespace: "ssvc", version: "1.0.0"}, "Y");
	const vulExploited = get_ssvc(ssvc_v2,{key: "E", namespace: "ssvc", version: "1.1.0"}, "A");
	setField("vul_public", vulPublic === true ? "True" : "False");
	setField("public_references", publicRefs.join("\n"));

	setField("vul_exploited", vulExploited === true ? "True" : "False");
	setField("exploit_references", exploitRefs.join("\n"));

	setField("ics_impact", xcontent.ics_impact ? "on" : "");
	const aiVal = (xcontent.ai_ml_system === true);
	setField("ai_ml_system", aiVal ? "on" : "");

	setField("share_release", xcontent.share_contact_with_vendor ? "True" : "False");
	const multi = get_ssvc(ssvc_v2,{key: "SC", namespace: "ssvc", version: "1.0.0"}, "M");
	setField("multiplevendors", multi === true ? "True" : "False");
	if(multi === true ) {
	    /* Skip first branch and get name with category vendor of
	       all branch first elements */
	    let other_vendors = productBranches.slice(1).map(function(u) {
		if(u.category == "vendor")
		    return u.name;
	    }).filter(Boolean).join('\n');
	    setField("other_vendors", other_vendors);
	} else {
	    setField("other_vendors", "");
	}

	const hasAck = Array.isArray(get(csaf, "document.acknowledgments", [])) &&
	      get(csaf, "document.acknowledgments", []).length > 0 &&
	      get(csaf,"document.acknowledgments.0.names.0", "Anonymous") !== "Anonymous";
	setField("credit_release", hasAck ? "True" : "False");

	setField("tracking", xcontent.Tracking_IDs || "");
	setField("comments", xcontent.private_comments || "");

	const entity_discoverer = get(csaf,"document.involvement.entities",[]).filter(x => x.category == "discoverer");

	if (entity_discoverer.length === 1 && entity_discoverer[0].contact) {
	    if (entity_discoverer[0].contact.email)
		setField("contact_email", entity_discoverer[0].contact.email);
	    if (entity_discoverer[0].contact.public_openpgp_key_url) {
		const pgp_url = restoreFromUrlOrDataUri(entity_discoverer[0].contact.public_openpgp_key_url);
		setField("reporter_pgp",  pgp_url);
	    } else {
		setField("reporter_pgp", "");
	    }
	}
	$form.trigger("change");
    }
});

function getCookie(name) {
    const m = document.cookie.match(new RegExp("(^|;\\s*)" + name + "=([^;]+)"));
    return m ? decodeURIComponent(m[2]) : null;
}
/* Demo and debug tools available via console/x-chrome-extensions */
async function submitCsafMultipart(csaf, fileInputEl) {
    const csrftoken = getCookie("csrftoken");
    const fd = new FormData();
    if(!csaf)
	throw new Error("A CSAF 2.1 document is required");
    fd.append("csaf", JSON.stringify(csaf));
    const file = fileInputEl?.files?.[0];
    if (file) fd.append("user_file", file);
    fd.append("csrfmiddlewaretoken", csrftoken || "");
    const res = await fetch("/vince/comm/api/vulreport/", {
	method: "POST",
	credentials: "include",
	headers: {
	    "X-CSRFToken": csrftoken,
	    "Accept": "application/json"
	},
	body: fd
    });
    const data = await res.json().catch(() => ({}));
    console.log("status:", res.status, "response:", data);
    return { ok: res.ok, status: res.status, data };
}
function load_example(url) {
    $.getJSON(url || "certcc-vu_834248.json").done(function(csaf) {
	populate_vulform_from_csaf(csaf);
    });
}

function saveFormData(form, STORAGE_KEY) {
    var formData = new FormData(form);
    var dataObj = {};

    formData.forEach(function (value, key) {
	if (Object.prototype.hasOwnProperty.call(dataObj, key) && dataObj[key]) {
	    if (dataObj[key] instanceof Array) {
		dataObj[key].push(value);
	    } else {
		dataObj[key] = [dataObj[key], value];
	    }
	} else {
	    dataObj[key] = value;
	}
    });

    localStorage.setItem(STORAGE_KEY, JSON.stringify(dataObj));
}

function dispatchDomEvent(el, eventName) {
    var evt;
    if (typeof Event === "function") {
	evt = new Event(eventName, { bubbles: true });
	el.dispatchEvent(evt);
    } else if (document.createEvent) {
	evt = document.createEvent("Event");
	evt.initEvent(eventName, true, true);
	el.dispatchEvent(evt);
    }
}

function isRadioOrCheckboxList(field) {
    if (!field) return false;
    if (typeof RadioNodeList !== "undefined" && field instanceof RadioNodeList) {
	return true;
    }
    return typeof field.length === "number" && typeof field.item === "function" && !field.tagName;
}

function toStringArray(val) {
    var out = [];
    if (!(val instanceof Array)) return out;
    for (var i = 0; i < val.length; i++) {
	out.push(String(val[i]));
    }
    return out;
}

function restoreFormData(form, STORAGE_KEY) {
    var savedData = localStorage.getItem(STORAGE_KEY);
    if (!savedData) return;

    var dataObj = JSON.parse(savedData);
    var keys = Object.keys(dataObj);

    for (var k = 0; k < keys.length; k++) {
	var key = keys[k];
	var value = dataObj[key];
	var field = form.elements[key];
	if (!field) continue;
	if (field.type === "file") continue;

	if (isRadioOrCheckboxList(field)) {
	    for (var i = 0; i < field.length; i++) {
		var item = field[i];
		var prevChecked = item.checked;
		if (item.type === "checkbox") {
		    if (value instanceof Array) {
			item.checked = toStringArray(value).indexOf(String(item.value)) !== -1;
		    } else {
			item.checked = String(item.value) === String(value);
		    }
		} else {
		    item.checked = String(item.value) === String(value);
		}
		if (item.checked !== prevChecked) {
		    dispatchDomEvent(item, "change");
		}
	    }
	    continue;
	}

	if (field.type === "checkbox") {
	    var prevBoxChecked = field.checked;
	    field.checked = Boolean(value);
	    if (field.checked !== prevBoxChecked) {
		dispatchDomEvent(field, "change");
	    }
	} else {
	    var nextVal = value !== undefined && value !== null ? String(value) : "";
	    if (field.value !== nextVal) {
		field.value = nextVal;
		dispatchDomEvent(field, "input");
		dispatchDomEvent(field, "change");
	    }
	}
    }
}

function cloneShallow(obj) {
    var copy = {};
    var keys = Object.keys(obj);
    for (var i = 0; i < keys.length; i++) {
	copy[keys[i]] = obj[keys[i]];
    }
    return copy;
}

function buildValidCombinations(pools) {
    var keys = Object.keys(pools);
    var raw = keys.reduce(function (acc, key) {
	var next = [];
	var vals = pools[key];
	for (var i = 0; i < acc.length; i++) {
	    for (var j = 0; j < vals.length; j++) {
		var item = cloneShallow(acc[i]);
		item[key] = vals[j];
		next.push(item);
	    }
	}
	return next;
    }, [{}]);

    /* Deduplicate semantically equivalent valid states where conditional fields are inactive */
    var seen = {};
    var validCombos = [];

    for (var r = 0; r < raw.length; r++) {
	var normalized = cloneShallow(raw[r]);

	if (normalized.comm_attempt === "True") {
	    normalized.why_no_attempt = "";
	    normalized.please_explain = "";
	} else {
	    normalized.first_contact = "";
	    normalized.vendor_communication = "";
	}

	if (normalized.multiplevendors === "False") {
	    normalized.other_vendors = "";
	}
	if (normalized.vul_public === "False") {
	    normalized.public_references = "";
	}
	if (normalized.vul_exploited === "False") {
	    normalized.exploit_references = "";
	}
	if (normalized.vul_disclose === "False") {
	    normalized.disclosure_plans = "";
	}

	var sig = JSON.stringify(normalized);
	if (!Object.prototype.hasOwnProperty.call(seen, sig)) {
	    seen[sig] = true;
	    validCombos.push(normalized);
	}
    }

    return validCombos;
}

function simulateAllValidCombinations(combinations, options, onComplete) {
    var opts = options || {};
    var stepDelayMs = typeof opts.stepDelayMs === "number" ? opts.stepDelayMs : 50;
    var form = document.getElementById("vulform");

    if (!form) {
	var missingFormErr = new Error("Could not find #vulform");
	if (typeof onComplete === "function") {
	    onComplete([missingFormErr]);
	    return;
	}
	throw missingFormErr;
    }

    var errorReport = [];
    var activeIteration = null;
    var activePhase = null;

    function recordError(err, detail) {
	errorReport.push({
	    iteration: activeIteration,
	    storageKey: activeIteration !== null ? "form" + activeIteration : null,
	    phase: activePhase,
	    message: err && err.message ? err.message : String(err),
	    stack: err && err.stack ? err.stack : null,
	    detail: detail || "",
	    combo: activeIteration !== null ? combinations[activeIteration] : null
	});
    }

    function onWindowError(message, source, lineno, colno, error) {
	recordError(error || new Error(message), source + ":" + lineno + ":" + colno);
    }

    function onUnhandledRejection(event) {
	var reason = event && event.reason ? event.reason : new Error("Unhandled promise rejection");
	recordError(reason, "promise");
    }

    function attachErrorListeners() {
	if (window.addEventListener) {
	    window.addEventListener("error", onWindowError);
	    window.addEventListener("unhandledrejection", onUnhandledRejection);
	}
    }

    function detachErrorListeners() {
	if (window.removeEventListener) {
	    window.removeEventListener("error", onWindowError);
	    window.removeEventListener("unhandledrejection", onUnhandledRejection);
	}
    }

    function finish() {
	detachErrorListeners();
	console.log("Completed " + combinations.length + " simulations. Errors found: " + errorReport.length);
	if (errorReport.length > 0 && console.table) {
	    var summary = [];
	    for (var i = 0; i < errorReport.length; i++) {
		summary.push({
		    iteration: errorReport[i].iteration,
		    storageKey: errorReport[i].storageKey,
		    phase: errorReport[i].phase,
		    message: errorReport[i].message
		});
	    }
	    console.table(summary);
	}
	if (typeof onComplete === "function") {
	    onComplete(errorReport);
	}
    }

    function runIteration(i) {
	if (i >= combinations.length) {
	    finish();
	    return;
	}

	activeIteration = i;
	var storageKey = "form" + i;
	var combo = combinations[i];

	try {
	    activePhase = "restore_and_saveFormData";
	    form.reset();
	    localStorage.setItem(storageKey, JSON.stringify(combo));
	    restoreFormData(form, storageKey);
	    saveFormData(form, storageKey);
	} catch (err1) {
	    recordError(err1, "Caught during iteration " + i + " (" + activePhase + ")");
	    setTimeout(function () {
		runIteration(i + 1);
	    }, stepDelayMs);
	    return;
	}

	setTimeout(function () {
	    try {
		activePhase = "click_csaf_label";
		var csafLabel = document.getElementById("csaf-label");
		if (!csafLabel) {
		    throw new Error("Element #csaf-label not found in DOM");
		}
		csafLabel.click();
	    } catch (err2) {
		recordError(err2, "Caught during iteration " + i + " (" + activePhase + ")");
	    }

	    setTimeout(function () {
		try {
		    activePhase = "click_vrf_label";
		    var vrfLabel = document.getElementById("vrf-label");
		    if (!vrfLabel) {
			throw new Error("Element #vrf-label not found in DOM");
		    }
		    vrfLabel.click();
		} catch (err3) {
		    recordError(err3, "Caught during iteration " + i + " (" + activePhase + ")");
		}

		setTimeout(function () {
		    runIteration(i + 1);
		}, stepDelayMs);
	    }, stepDelayMs);
	}, stepDelayMs);
	console.log("Running iteration : ", i);
    }

    attachErrorListeners();
    runIteration(0);
}

function runTests(options, onComplete) {
    var opts = options || {};
    var stepDelayMs = typeof opts.stepDelayMs === "number" ? opts.stepDelayMs : 50;
    var logJson = Boolean(opts.logJson);

    var validValuePools = {
	comm_attempt: ["True", "False"],
	why_no_attempt: ["1", "2", "3"],
	please_explain: ["Reason provided for test"],
	first_contact: ["2026-11-01"],
	vendor_communication: ["Vendor contacted"],
	vendor_name: ["Test Vendor"],
	multiplevendors: ["False", "True"],
	other_vendors: ["Other Vendor A\nOther Vendor B"],
	product_name: ["Test Product"],
	product_version: ["1.0.0", "unknown"],
	ics_impact: [false, true],
	ai_ml_system: [false, true],
	vul_description: ["Technical vulnerability description"],
	vul_exploit: ["Exploitation steps and preconditions"],
	vul_impact: ["Impact and gained privileges"],
	vul_discovery: ["Discovery method and tooling"],
	vul_public: ["False", "True"],
	public_references: ["https://example.org/public-ref"],
	vul_exploited: ["False", "True"],
	exploit_references: ["https://example.org/exploit-ref"],
	vul_disclose: ["False", "True"],
	disclosure_plans: ["Coordinated disclosure timeline"],
	contact_name: ["Test User"],
	contact_org: ["Test Org"],
	contact_email: ["test@example.com"],
	share_release: ["True", "False"],
	credit_release: ["True", "False"],
	reporter_pgp: ["https://example.org/key.asc"],
	tracking: ["VU#123456"],
	comments: ["Private test comment"],
	cisa_please: [false, true]
    };

    var allValidCombos = buildValidCombinations(validValuePools);
    console.log("Total valid combinations:", allValidCombos.length);
    if (logJson) {
	console.log("JSON array:", JSON.stringify(allValidCombos, null, 2));
    }

    simulateAllValidCombinations(allValidCombos, { stepDelayMs: stepDelayMs }, onComplete);
}

/* To run full testCases
   runTests({ stepDelayMs: 50, logJson: false }, function (errorReport) {
   console.log("Finished with errors:", errorReport.length);
   });
*/
