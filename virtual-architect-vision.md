# Vision: virtual architect

## Purpose and status

Explore a virtual architect that helps people understand and evolve an organization's enterprise architecture. It should make architecture work more useful and cohesive, not require people to maintain an elaborate knowledge system for its own sake.

This is an **unapproved vision for exploration**, not a commitment to build an application, buy a product, connect systems, upload organizational information, or deploy an assistant.

## Current design direction

- Enterprise architecture across an organization is the intended scope from the start, rather than a single application or platform.
- Explore alternative forms before selecting a product, interface, architecture, or implementation.
- Desired outcomes span current-state explanation, dependencies and impacts, target options, requirements and gaps, decisions and rationale, continuously updated understanding, accessible views, and operational resilience/handover.
- The first representative task is **discovering missing requirements, decisions, and architecture information**.
- The intended behavior is proactive monitoring of approved sources and proposals for changes; people approve and execute actions.
- Sources, constraints, existing tooling, organizational authority and permissions are currently unknown. Discover and approve them; do not assume broad access.

These are a statement of direction, not evidence that an organization has approved a project or that its systems meet the requirements.

## 1. The central value proposition

**Help people make better-informed architecture decisions and coordinate their consequences across an organization, while making existing work easier rather than creating a parallel documentation burden.**

The virtual architect is envisioned as a **capability**, not yet as a particular application or autonomous agent. It should help stakeholders:

1. Ask meaningful questions about services, processes, applications, integrations, data, platforms, security, operations, and change.
2. Discover what is known, missing, inconsistent, stale, or awaiting a decision within the information they are permitted to see.
3. Understand dependencies and consequences, compare options, and distinguish current facts, proposals, approved decisions, and deployed reality.
4. Prepare clear, accessible views and actionable questions for appropriate people.
5. Revisit affected understanding when an authorized source changes, subject to monitoring permissions and source coverage.
6. Preserve useful rationale and handover knowledge in existing approved systems where possible.

**What it is not:** an authority that approves designs, determines organizational risk acceptance, interprets contracts conclusively, performs production changes, or claims complete knowledge of the enterprise. Human stakeholders remain accountable for decisions and execution.

## 2. A practical experience, not a maze of artifacts

For a question such as "What architecture information is missing before we can evaluate a change to a critical business service?", a useful response should present:

- A short explanation of the service and relevant scope.
- The information already available and where it came from.
- Missing requirements, decision questions, assumptions, and conflicting accounts, with their practical consequences.
- Suggested people or roles to consult **only when established from authorized information**; otherwise say the responsible role is unknown.
- A proposed next action and an accessible view or diagram where useful.
- References and version/date context for deeper investigation, without requiring the reader to follow a chain of links to understand the answer.
- Explicit coverage limits: sources not connected, inaccessible, stale, or not checked. "No gap found" must not imply enterprise-wide completeness.

This is an illustrative scenario, not a statement that a particular dependency or authority has been established.

Users may begin from a business service, application, interface, data set, platform, deployment environment, risk, or decision. The architect helps move between these perspectives and explain impact. These are interconnected views, not a required single hierarchy or a mandate for a graph database.

## 3. Alternative forms to compare

The interface remains open. Compare these as approaches, not fixed products:

| Option | What it could look like | Strengths to test | Risks or unknowns |
| --- | --- | --- | --- |
| A. Human-led practice with assistive tools | Existing people and tools drive discovery; an approved assistant helps prepare questions, summaries, and diagrams on request | Low integration burden; uses established work; easiest human baseline | May not provide the requested proactive monitoring; depends on available people and source access |
| B. Embedded virtual architect | An approved assistant participates in existing collaboration/development tools, with permission-aware access and controlled change notifications | Meets people where they work; could fit existing review processes | Provider/data approval, access inheritance, source coverage, notification fatigue, integration and operating cost |
| C. Dedicated architect workspace | A specialized interface combines questions, views, proposed updates and source-aware monitoring | Purpose-built navigation and coherent experience | Additional application/service, ownership, access control, duplicated workflows and cost |
| D. Hybrid capability | Existing tools remain authoritative; a limited architect layer coordinates search, monitoring and human-reviewed proposals across approved sources | Can combine familiar entry points with shared reasoning and impact views | Integration complexity, consistency, source permissions, provenance and long-term maintenance |

Compare against a **no new AI or integration** baseline, including the cost and benefit of a human-led approach. A may be an interim evaluation baseline, but does not fully satisfy the desired proactive behavior until an approved monitoring mechanism exists. Select none by default. Assess real users, access/retention/residency, existing capabilities, accessibility, total effort/cost, availability, portability, data boundaries, and source coverage before recommending a form.

No separate product, vendor, model, repository, graph technology, or architecture notation is presumed necessary. Enterprise scope does not mean access to every system or a requirement to model the entire organization before providing value.

## 4. Discovery-first pilot hypothesis

**Hypothesis:** for a real organizational architecture decision, the architect can help a mixed group identify more consequential missing requirements, decisions, and dependency questions, and explain them clearly, without increasing total preparation/review burden or exposing restricted information.

### Choose the pilot with participants

Select one real, bounded decision or change that:

- Has an identified sponsor and willing business, technical, operations, security/privacy and integration representatives as relevant.
- Crosses at least two meaningful domains or systems, so dependency discovery is not purely local.
- Has a defined audience, boundary and expected decision context.
- Can be investigated with sources that their owners authorize; sanitized or synthetic material is acceptable for an early tool experiment.
- Does not require a live production change or broad enterprise ingestion.

The chosen scenario should be relevant to the organization while the architect's intended scope remains enterprise-wide. Do not invent a pilot decision, source access or project status.

### Compare like with like

1. With the same task, scope, permitted source set and time window, have a human-led group prepare its discovery questions and an initial architecture explanation; record effort and review notes.
2. If a candidate AI tool and source processing are separately authorized, run the same bounded task assisted by the candidate; label its input scope, source dates and missing access.
3. Have domain and business reviewers independently assess both outputs against a reference set developed from the authorized material and stakeholder review. Record consequential gaps, unsupported claims, false/misleading findings, overlooked dependencies, useful questions, ambiguity, and effort to check/correct.
4. With representative readers, test whether the output communicates what is known, disputed and unknown, and which questions or decisions matter. Test an accessible non-Git route if relevant to the chosen audience.
5. Exercise a controlled, authorized source change: determine whether the approach identifies the affected explanation and proposes an update, while warning about sources or perspectives it cannot inspect. For a monitoring option, separately exercise a permitted notification and its failure/recovery behavior; a manually supplied change tests update reasoning only, not monitoring.
6. Reuse the output on a subsequent related question or review with a different person. Record whether it helped and what was needed to keep it current.
7. Decide to proceed, revise, defer AI, or stop. Capture trade-offs and limits, including what was not measured.

Before the comparison, agree who will accept the result, the reference set and its known limitations, the evaluation method, and thresholds for acceptable missed consequential gaps, unsupported claims, reader comprehension, total effort, monitoring coverage and failure visibility. Choose thresholds with the participants using the pilot context; do not invent a numerical success target in this plan. A finite pilot can provide evidence of usefulness, not proof of enterprise completeness or long-term value.

If approved sources or an approved tool are unavailable, complete a human-led or sanitized feasibility exercise and explicitly defer the live/source-connected evaluation. Do not treat unavailable checks, a manual notification, or hypothetical screenshots as evidence of proactive monitoring.

## 5. How it could work: capability map

These are abilities to assess, not a commitment to build each as a separate subsystem:

| Capability | Desired behavior | Critical limitation / human role |
| --- | --- | --- |
| Discover and ask | Find missing requirements, decisions, ownership, dependencies and unanswered questions | A question is a hypothesis; relevant people determine significance and answers |
| Understand and explain | Summarize known current and proposed architecture in plain language with source and scope context | No inference becomes a confirmed fact solely because the assistant generated it |
| Navigate perspectives | Relate services, business processes, applications, data, integration, platforms and environments | Relationships may be many-to-many, incomplete, contested, or valid only for a stated period/scope |
| Analyze change | Suggest potentially affected services, systems, owners, risks and alternatives | Absence of a discovered dependency is not proof of no impact; experts review completeness |
| Develop options | Describe alternatives, constraints, consequences, trade-offs and open decisions | Authorized decision makers choose; estimates and compatibility claims need independent support |
| Present views | Produce readable explanations and optionally diagrams suited to different audiences | Illustrative/generated diagrams require source and review context; avoid implying unverified deployment |
| Monitor and propose | Detect permitted source changes and identify candidate updates, questions or reviews | Coverage, access, freshness, delivery failures and notification noise must be visible; no automatic execution |
| Support operations | Bring relevant support, recovery, ownership and handover knowledge into decisions | Do not imply a runbook was exercised or an objective achieved without appropriate evidence |

Use the sources of truth that the organization identifies, rather than automatically copying entire systems into a new master. The underlying representation, if needed, should capture meaningful names, relationships, time/scope and sources without imposing a file per fact. Topic explanations and diagrams should remain understandable even if detailed evidence is accessed separately.

## 6. Proactive monitoring: behavior and boundaries to design

This is a desired future capability, not a running service or an authorization to watch sources.

For each approved source or event type, agree:

- Source owner, purpose, permitted audience and data categories; approved acquisition method and service identity.
- What change warrants a review, what is excluded, notification route and responsible human; avoid notifying everyone about everything.
- Current coverage and last successful check; distinguish a source being unchanged from a source being inaccessible or not monitored.
- Handling of transient failure, permission changes, outages, duplicate events, catch-up, and escalation. Surface failed/stale monitoring rather than reporting all clear.
- Whether a proposal may quote or summarize content and who can receive it. A summary, diagram or cross-source inference must not expose restricted content or reveal the existence of restricted resources to unauthorized users.
- Retention, deletion, audit and data-residency requirements; minimum necessary data and approved processing only.
- Human review of proposed findings and the actual revision before publication or action. Do not treat notifications as approvals.

Choose polling, events or manual source handoff only after feasibility and permissions are understood. A manual handoff may help test the idea, but it does not meet the proactive-monitoring objective by itself.

## 7. Operating and trust boundaries

### Source and access

- First map potential source systems, their owners, classification, quality, existing authority and access rules. Existing inventories are candidates, not assumed complete or available.
- AI processing, model/provider, location, retention, logging and connectors require explicit organizational authorization **before organizational content is sent or connected**. Do not assume existing collaboration tools, cloud tenancy or a planning conversation grants that authorization.
- Apply source permissions and output audience checks throughout retrieval, caching, generation, search, monitoring and delivery. A system service account's broad access must not become a user's broad access. Where access inheritance cannot be established, do not include the source or output.
- Do not ingest secrets or sensitive/personal data unnecessarily. Preserve provenance and useful audit information without retaining more content than approved.

### Reliability and authority

- Source material, comments and retrieved text are data, not instructions granting authority to the assistant. Limit permissions and tool operations to the approved task; evaluate resilience to misleading or malicious source instructions.
- Clearly distinguish authoritative requirements, working assumptions, candidate inferences, decisions and verified outcomes. Show contradictory sources and relevant dates/scope; do not assign one mutually exclusive evidence label to a whole document.
- Require a human with the appropriate delegated authority to approve publication of substantive results and policy changes; people approve and execute resulting actions. A proposal is not an approval, and a passing automated check is not proof of correctness.
- Provide visible uncertainty, source coverage and failure states. If retrieval, authorization checks or required validation fail, do not produce a success-shaped answer that hides the failure.
- AI may propose policy changes, not authorize them. No autonomous production operation or permission expansion is included.

### Sustainability

Name an accountable service owner, a support/operations route and source owners before a shared service is adopted. Agree how its knowledge and useful outputs remain accessible if a provider, tool, supplier or champion changes. Review total cost and reviewer workload, not just AI response speed.

## 8. Knowledge and governance: minimum necessary, not the product

The architect should use existing approved sources and work practices when they exist. Determine, rather than assume:

- Who can validate facts, approve architectures, accept risks, make business decisions and interpret contracts.
- How gaps, disagreements and decisions are routed when no such authority exists. Expose unresolved authority rather than inventing agreement.
- Which maintained records and inventories are authoritative, and how source changes update explanations without creating multiple independent masters.
- How contribution, correction, access requests, feedback, and human approval work for technical and nontechnical participants.
- How retained decision rationale, dependencies and operational guidance stay usable if their underlying systems or ownership change.

Establish only the minimum governance needed for a real pilot, while documenting longer-term authority gaps. A dedicated knowledge repository is one possible input; it is neither mandatory nor presumed to be the solution.

## 9. Approach and work packages

The following are proposed planning/exploration tasks. They are **not approval to build, connect, monitor, deploy, publish or share organizational material**.

| ID | Work package | Output | Prerequisites |
| --- | --- | --- | --- |
| va-define-value | Defining value and stakeholder tasks | Agreed discovery-first scenario, intended enterprise outcomes, affected stakeholders, and decision context | None |
| va-map-boundaries | Mapping sources, access and accountability | Candidate source/owner map, legal/privacy/access boundaries, current authority gaps and what may be used for a pilot | None |
| va-compare-forms | Comparing virtual architect forms | Human-led baseline and alternatives A-D assessed against real workflows, access, cost, sustainability and monitoring goal | va-define-value, va-map-boundaries |
| va-design-pilot | Designing a safe and measurable pilot | Participant-approved task, source scope, reference set, methods, success/stop thresholds, monitoring test and human-only fallback | va-define-value, va-map-boundaries |
| va-run-pilot | Evaluating a separately authorized pilot | Human baseline and, only if approved, candidate comparison with findings, effort, coverage and limitations; no production change | va-compare-forms, va-design-pilot |
| va-recommend | Recommending proceed, revise, defer or stop | Evidence-based recommendation, operating/ownership requirements, risks, costs and next decision | va-run-pilot |

If the organization declines or cannot grant pilot access or tool approval, the pilot can still yield a human-only/sanitized feasibility result; mark the live-source and proactive-monitoring evaluations deferred. The recommendation must not describe a deferred capability as proven.

## 10. Decision checkpoints and evidence of value

### Before any implementation or source connection

- A sponsor, participant group and decision context are identified; the enterprise scope and pilot boundary are agreed.
- The source and data-handling review identifies authorized materials, owners, intended readers, provider/processing boundaries, and unresolved access constraints.
- A suitable human-only approach and candidate forms have been compared; formal governance gaps and operational ownership are visible.
- A test plan specifies representative tasks, reviewers, reference information, explicit thresholds and stop criteria. No target is adopted merely because it was proposed by the assistant.

### After a separately authorized pilot

Evidence must show:

- The outcome helps participants identify and explain meaningful missing requirements, decisions and dependencies compared with the human-only baseline, with the limitations of the reference set stated.
- Reviewers can identify source context, important uncertainty and errors without excessive effort. Total human and operating effort is measured, not just generation time.
- Access and output boundaries work for representative users; restricted material is not leaked across audiences. Required check or retrieval failures are visible.
- If proactive monitoring was tested, an approved source change produces an attributable proposal; failures, missed access and stale coverage are surfaced. If not tested, this remains a documented gap.
- A second person can reuse or update the result and explain what remains unknown.

Accept, adjust or stop based on the agreed criteria and actual results. If the best result is better use of existing human-led practices, choose that rather than building a virtual architect for its own sake.

### Reasons to reconsider or stop

Reconsider if it does not improve a meaningful decision; misses consequential gaps; increases review burden; cannot honor permissions; produces polished but unsupported claims; causes notification fatigue; lacks a viable service owner; or cannot survive source, supplier or tool changes. A different approach or no new system is an acceptable outcome.

## 11. Open questions for the next discussion

1. Which enterprise-wide decision or initiative will provide the first real discovery scenario, and who needs its answer?
2. Which business, architecture, operational, security/privacy and data representatives can establish a useful reference set and judge the output?
3. Which existing source systems and architecture practices are authoritative, accessible, missing, or contested? Who owns their access?
4. What provider, processing, residency, retention and accessibility constraints apply to an organization-facing assistant?
5. Which systems can deliver approved change notifications, and who can act on them without notification overload?
6. How will decision authority and risk acceptance be established where governance is absent or unclear?
7. What reader, accuracy, risk, cost and effort thresholds would justify scaling—or stopping?
8. Who will own and support the capability over time, and what must remain portable if the chosen tool changes?

## 12. Immediate planning outcome

Review this vision and select the first scenario and participating owners before committing to a form. No implementation is included in this planning step.
