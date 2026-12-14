  function eventSourceCoverage(x) {
    if(x.Unavailable) return x.Status||'Unavailable';
    return x.Limited?'Limited':x.Rejected?'Partial':'Within limit';
  }
  function eventSelection(r) {
    return r.SupportBundle?.Activity||r.Endpoint?.Activity;
  }
  function mitigationSelection(r) {
    return r.SupportBundle?.MitigationActivity||r.Endpoint?.MitigationActivity;
  }
  function showMitigationEvents(r) {
    const data=mitigationSelection(r);
    if(!data||(!data.Records&&!data.Limited&&!r.Endpoint)) return;
    const records=arr(data.Rows),policy=r.SupportBundle?r.CABIntelligence?.MitigationPolicy:r.Endpoint?.MitigationPolicy;
    const summary=panel(head('Exploit protection',fmt(data.Records)+' events · Windows Security-Mitigations provider'),
      body(el('div','run-times',tag(fmt(data.Blocked)+(data.Blocked===1?' block':' blocks')),tag(fmt(data.Audited)+(data.Audited===1?' audit':' audits')),
        tag(fmt(data.Continued)+' continued'),tag(fmt(data.Terminations)+(data.Terminations===1?' termination indicated':' terminations indicated')),
        tag(fmt(data.Unmapped)+' unmapped',data.Unmapped?'warn':'info')),
      hint('Counts refer to event records. One application may produce many records. A block can reflect a compatibility issue and does not establish a malware detection.')));
    summary.setAttribute('aria-label','Mitigation outcomes');
    main.append(summary);
    if(data.Limited) main.append(notice('Some mitigation records reached a limit or were unavailable. Rejected records · '+fmt(data.Rejected)+'. Check the collection table for each source.'));
    function inspect(x) {
      const flags=arr(policy?.Settings).filter(f=>x.Image&&f.Scope==='Application'&&
        text(f.Application).toLowerCase()===text(x.Image).toLowerCase());
      const member=arr(r.SupportBundle?.Files).find(f=>f.File===x.Log);
      detail(text(x.Mitigation),descriptions([['Recorded result',x.Outcome],['Image name',x.Image],['Time (UTC)',x.Timestamp],['Channel',x.Channel],
        ['Event ID',x.Id],['Version',x.Version],['Record',x.Record],['Log',x.Log],...(member?[['Log SHA-256',member.Sha256]]:[])]),
        flags.length?group('Policy flags for the same name',
          descriptions(flags.slice(0,20).map(f=>[text(f.Mitigation)+' · '+text(f.Setting),text(f.Value)+' · '+text(f.Status)+' · line '+text(f.Line)])),
          hint('Showing '+fmt(Math.min(20,flags.length))+' of '+fmt(flags.length)+' flags. Name matches exclude path-specific rules. The policy snapshot may be from another time or device.')):
          hint('No matching name-only XML entry in this report. Windows defaults, path-specific rules and other policy sources can still apply.'),
        hint('The image name omits directories. No executable, policy assignment or action by antivirus has been verified from this record.'));
    }
    if(records.length) main.append(grid('Exploit protection events',records,[
      openCol('Mitigation','Mitigation',inspect),col('Result','Outcome'),col('Image name','Image'),col('Event ID','Id'),col('Version','Version'),
      col('Time (UTC)','Timestamp'),col('Channel','Channel'),col('Record','Record'),col('Log','Log')
    ],{filters:[['Event outcomes',x=>x.Outcome],['Process images',x=>x.Image],['Mitigation channels',x=>x.Channel]],
      sub:'Select a mitigation to see the event source and any application flags reported under the same name. Separate exports can overlap.'}));
    main.append(grid('Mitigation collection',arr(data.Selections),[
      col('Log','Log'),numCol('Returned','Returned'),numCol('Limit','Limit'),numCol('Rejected','Rejected'),
      col('Coverage',eventSourceCoverage)
    ],{sub:'Newest matching records first, with an additional shared limit for archives. The general event index has a separate sample.'}));
  }
  function eventJump(review,mitigations) {
    if(!review&&!mitigations?.Records&&!mitigations?.Limited) return;
    const counts=[];
    if(review) counts.push(fmt(review.Detections)+' detections',fmt(review.CompletedScans)+' completed scans',
      fmt(review.Unpaired)+' unpaired or ambiguous groups');
    if(review?.UpdateErrors) counts.push(fmt(review.UpdateErrors)+' update errors');
    if(mitigations?.Records) counts.push(fmt(mitigations.Records)+(mitigations.Records===1?' mitigation event':' mitigation events'));
    if(review?.Limited||mitigations?.Limited) counts.push('Limited sample');
    main.append(panel(head('Event review',counts.join(' · '),
      button('Review events',()=>go('events'),'','next'))));
  }
  function showUpdateHistory(data,display) {
    const updates=data.Updates;
    if(!updates?.Observed) return;
    const type=x=>text(x.Area)+(number(x.IntelligenceIndex)!=null?' · '+x.IntelligenceIndex:'');
    const hours=v=>number(v)==null?'—':fmt(v,4)+' h';
    const reference=x=>text(x.Stream)+' · '+text(x.Log);
    const inspect=x=>detail(text(x.Outcome)+' · '+text(x.Id),
      group(type(x),descriptions([
        ['Error time (UTC)',display(x.Timestamp)],['Event record',x.Record],['Error code',x.ErrorCode],
        ['Source index',x.SourceIndex],['State index',x.StateIndex],['Update type index',x.UpdateTypeIndex],['Event source',reference(x)]])),
      group(text(x.Status),descriptions([
        ['Next success (UTC)',display(x.NextUtc)],['Event record',x.NextRecord],['Version',x.NextVersion],['Observed interval',hours(x.GapHours)]])),
      hint('The next success must share the source, log, update family and reported intelligence type. A later event cannot confirm the same transaction was retried.'));
    if(arr(updates.Failures).length) main.append(grid('Update failures',arr(updates.Failures),[
      openCol('Follow-up','Status',inspect),col('Family',type),col('Time (UTC)','Timestamp',display),
      col('Event','Id'),col('Code','ErrorCode'),col('Gap','GapHours',hours,true,'','Gap (hours)'),col('Next version','NextVersion')
    ],{sub:'Select a follow-up for the source indexes and later evidence. A fallback event records an attempt only.',
        filters:[['Follow-up status',x=>x.Status],['Failed family',type]]}));
    main.append(grid('Update history',arr(updates.Families),[
      col('Family',type),numCol('Events','Records'),numCol('Successes','Successes'),numCol('Errors','Failures'),
      col('Last success (UTC)','LastSuccessUtc',display),col('Last version','LastVersion'),
      col('Median gap','MedianGapHours',hours,true,'','Median gap (hours)'),col('Longest gap','LongestGapHours',hours,true,'','Longest gap (hours)'),
      col('Source',reference)
    ],{sub:'Intervals use recorded successes in one event stream. Missing events can widen gaps. Version and timing describe this sample only.',
      filters:[['Update families',x=>x.Area]]}));
  }
  function showTextEvents(r) {
    const data=r.CABIntelligence?.OperationalHistory;
    if(!data) return;
    const rows=arr(data.Rows),sources=arr(data.Sources);
    const total=el('div','run-times',tag(fmt(data.Headers)+' headers'),tag(fmt(data.Selected)+' selected'),
      tag(fmt(sources.length)+(sources.length===1?' file':' files')),
      tag(fmt(data.Conflicts)+(data.Conflicts===1?' conflicting field':' conflicting fields'),data.Conflicts?'warn':'info'));
    const card=panel(head('CAB operational log','Text and backup files may overlap. The original clock and file order are preserved.'),
      body(total,hint('These records stay separate from the event log totals. A text response or a matching test label cannot verify remediation.')));
    card.setAttribute('aria-label','CAB event coverage');
    main.append(card);
    if(!data.Headers) main.append(notice('No recognised Defender event headers. This export may use a different text format.'));
    if(data.Limited) main.append(notice('Some detail groups reached the limit of '+fmt(data.Limit)+' records. Header counts include all recognised events.'));
    const source=x=>sources.find(f=>f.File===x.File);
    const printInfo=x=>group('Original member',descriptions([['File',x.File],['Copy',x.Copy],['Line',x.Line],['SHA-256',source(x)?.SourceHash]]));
    const show=x=>detail('Event '+text(x.Id),group(x.Area,descriptions([['Recorded',x.Timestamp],['Result',x.Outcome],
      ['Test label',x.TestLabel],['Threat ID',x.ThreatId],['Scan ID',x.ScanId],['Error code',x.ErrorCode],['Version',x.Version],['Conflicts',x.Conflicts]])),
      printInfo(x),hint('Only selected fields are retained. The timestamp can be local to the source computer. Confirm time zone, detection identifier and response in the native event log.'));
    if(rows.length) main.append(grid('CAB event details',rows,[
      openCol('Event ID','Id',show),col('Recorded','Timestamp'),col('Area','Area'),col('Result','Outcome'),
      col('Test label','TestLabel'),col('Error','ErrorCode'),col('Version','Version'),col('Copy','Copy'),numCol('Line','Line'),col('Member','File'),
      col('Scan ID','ScanId'),col('Threat ID','ThreatId')
    ],{filters:[['Text event categories',x=>x.Area],['Text event copies',x=>x.Copy],['Text event IDs',x=>x.Id]],
      sub:'Scan, response, security control and update events. Check version and result fields in the original language if the matching label was unavailable.'}));
    const scans=arr(data.Scans);
    if(scans.length) {
      const confirmed=new Map();
      for(const row of arr(eventSelection(r)?.Incidents)) {
        if(row.Kind!=='Scan'||!row.Link||row.StartId!==1000||![1001,1002].includes(row.EndId)||
          !['Completed','Stopped'].includes(row.Outcome)) continue;
        const key=lower(row.Link);
        confirmed.set(key,confirmed.has(key)?null:row);
      }
      const native=x=>x.State==='Both records'?confirmed.get(lower(x.ScanId)):null;
      const verified=x=>native(x)?.EndId===x.EndId&&native(x)?'Matching ID':'Unconfirmed';
      const open=x=>{
        const other=verified(x)==='Matching ID'?native(x):null;
        const events=rows.filter(v=>v.ScanId===x.ScanId&&v.File===x.File);
        detail(text(x.State),group('Scan ID',descriptions([['Identifier',x.ScanId],['Member',x.File],
          ...events.slice(0,20).map(v=>['Event '+text(v.Id),text(v.Timestamp)+' · Line '+text(v.Line)])])),
          other?group('Native event records',descriptions([['Source',other.Log],['Start',other.StartRecord],['End',other.EndRecord],
            ['Outcome',other.Outcome],['Elapsed',duration(other.ElapsedMs)]])):hint('No unique native scan with the same ID and end event was found.'));
      };
      main.append(grid('CAB scan IDs',scans,[
        openCol('Records','State',open),col('Identifier','ScanId'),col('Native evidence',verified),
        numCol('Start line','StartLine'),numCol('End line','EndLine'),col('End event','EndId'),col('Member','File')
      ],{filters:[['Text scan states',x=>x.State],['Native ID match',verified]],size:6,
        sub:'Grouped within one text file. Matching ID requires the same start and end event IDs and a unique native scan ID. Duration comes only from native records.'}));
    }
    main.append(grid('CAB header counts',arr(data.Summary),[
      col('Area','Area'),col('ID','Id'),col('Result','Outcome'),numCol('Headers','Headers'),numCol('Details','Selected'),
      col('Selection',x=>x.Limited?'Limited':x.Selected?'Selected':'Header only'),col('Copy','Copy'),col('Member','File')
    ],{sort:3,size:8,sub:'Configuration events, routine cloud records and unclassified IDs are counted by header.'}));
  }
  function showLogDigests(r) {
    const data=r.CABIntelligence?.DetectionLogs;
    if(!data) return;
    const records=arr(data.Rows),digests=arr(data.Digests);
    const origin=x=>group(text(x.Marker),descriptions([
      ['Member',x.SourceFile],['Line',x.Line],['Recorded',x.Timestamp],['Clock',x.Clock],
      ['Reported label',x.TestLabel],['Digest result',x.DigestStatus],['Member SHA-256',x.SourceHash]]));
    const hashDetail=x=>group('File content',descriptions([['SHA-256',x.Sha256]]));
    const caution='A shared digest identifies matching file content. Only a native detection ID can link a response to a detection here.';
    const view=x=>detail(text(x.Marker),origin(x),x.Sha256?hashDetail(x):hint('No unique SHA-256 in a complete digest trailer.'),hint(caution));
    const label=x=>x.TestDigest===true?'EICAR digest':x.Mismatches?'Label mismatch':'Recorded digest';
    const list=x=>{
      const matches=records.filter(z=>z.Sha256===x.Sha256);
      detail(label(x),hashDetail(x),hint(caution),...matches.slice(0,20).map(origin),
        matches.length>20?hint('Showing the first 20 records. Search the log records for the full hash to see all matches.'):null);
    };
    if(data.Omitted) main.append(notice(fmt(data.Omitted)+' detection log records exceeded the line length or record limit. Hashes cover retained records only.'));
    if(digests.length) main.append(grid('File hashes in Defender logs',digests,[
      openCol('Match',label,list),numCol('Members','Sources'),numCol('Records','Records'),
      numCol('MPLog','MPLog'),numCol('MPDetection','MPDetection'),numCol('Label mismatches','Mismatches'),col('SHA-256','Sha256')
    ],{sub:caution}));
    main.append(grid('Detection log records',records,[
      openCol('Marker','Marker',view),col('Member type','LogType'),col('Recorded','Timestamp'),
      col('Clock','Clock'),col('Test label','TestLabel'),col('Digest result','DigestStatus'),numCol('Line','Line'),
      col('Member','SourceFile'),col('SHA-256','Sha256')
    ],{filters:[['Digest results',x=>x.DigestStatus],['Marker types',x=>x.Marker],['Detection log types',x=>x.LogType]],
      sub:'Markers can repeat across logs. Cleanup markers do not establish an outcome. Times are shown as recorded.'}));
  }
  function eventReview(r) {
    const data=eventSelection(r);
    if(!data) {showMitigationEvents(r);showTextEvents(r);showLogDigests(r);return;}
    const incidents=arr(data.Incidents),ops=arr(data.Events);
    const detections=arr((r.SupportBundle||r.Endpoint)?.Detections);
    const tone=key=>['Completed','Protective action recorded','Updated'].includes(key)?'ok':
      ['Action error','No remediation','Update failed','Failure','Disabled'].includes(key)?'bad':'warn';
    const display=t=>text(t).replace('T',' ').replace(/\.\d+(Z)?$/,'');
    const summary=el('section','timing-summary',
      el('div','line timing-caption',hint('Matching requires one source, a shared identifier and ordered records.'),
        tag(fmt(data.Unpaired)+' unpaired or ambiguous',data.Unpaired?'warn':'ok')),
      el('div','metrics',
        kpi('Detections',fmt(data.Detections),fmt(data.LinkedResponses)+' with a linked response','shield'),
        kpi('Protective actions',fmt(data.ProtectiveResponses),'Latest linked response','lock','ok'),
        kpi('Response P95',duration(data.P95ResponseMs),'Detection to last action','clock','purple'),
        kpi('Completed scans',fmt(data.CompletedScans),fmt(data.UpdateErrors)+(data.UpdateErrors===1?' update failure':' update failures'),'scan')));
    summary.setAttribute('aria-label','Event review summary');
    main.append(summary);
    if(data.Limited) main.append(notice('Some records were unavailable or reached a collection limit. Rejected records · '+fmt(data.Rejected)+'. Missing events may be outside the sample.'));
    function inspect(item) {
      const isThreat=item.Kind==='Detection';
      const rows=(isThreat?detections:ops).filter(e=>e.Log===item.Log&&e.Stream===item.Stream&&
        (item.Link?(isThreat?e.DetectionId:e.ScanId)===item.Link:e.Record===item.StartRecord||e.Record===item.EndRecord))
        .sort((a,b)=>a.Record-b.Record);
      detail(text(item.Outcome),
        group(text(item.Kind),descriptions([
          ['Source',text(item.Stream)+' · '+text(item.Log)],['Identifier',item.Link],
          ...(isThreat?[['Threat',item.Threat],['Reported action',item.Action],['Error code',item.ErrorCode],
            ['Earlier failed responses',fmt(item.PriorErrors)]]:[]),
          ['Elapsed',duration(item.ElapsedMs)],['End records',fmt(item.Responses)]])),
        group('Recorded sequence',...rows.map(row=>el('div','event-step',
          el('span','iconbox',icon(row.Id===1116||row.Id===1000?'scan':'clock')),
          el('div','',el('strong','',text(row.Id)+' · '+text(row.Outcome)),
            hint(text(row.Timestamp)+' · Record '+text(row.Record)),
            row.Action?hint(text(row.Action)+' · '+text(row.ErrorCode)):null)))),
        hint(isThreat?'The latest linked response determines this outcome. Confirm the current device state before closing a case.':
          'Completion confirms a scan finished. It does not show which files were scanned or establish that a threat was detected.'));
    }
    main.append(grid('Linked events',incidents,[
      col('Outcome','Outcome',(v,row)=>button(text(v),()=>inspect(row),'link')),
      col('Family','Kind'),col('First event (UTC)','FirstUtc',display),col('Start','StartId'),col('End','EndId'),
      timeCol('Elapsed','ElapsedMs'),col('Threat','Threat'),col('Log','Log')
    ],{filters:[['Event family',r=>r.Kind],['Linked outcome',r=>r.Outcome],['Source log',r=>r.Log]],
      sub:'Select an outcome for the event sequence. Elapsed time uses the first and last event timestamps, including any intervening responses.',
      blank:'No detection or scan sequences in the selected evidence.'}));
    showUpdateHistory(data,display);
    showMitigationEvents(r);
    if(arr(data.Selections).length) main.append(grid('Event collection',arr(data.Selections),[
      col('Category','Category'),numCol('Returned','Returned'),numCol('Limit','Limit'),numCol('Rejected','Rejected'),
      col('Coverage',eventSourceCoverage),col('Log','Log')
    ],{sub:'Each category is sampled separately, newest first. Archives also share a total record limit. The event log may have rotated before collection.'}));
    if(ops.length) main.append(grid('Operational history',ops,[
      col('Time (UTC)','Timestamp',display),col('ID','Id'),col('Area','Area'),
      col('Result','Outcome',v=>['Update failed','Failure','Disabled','Stopped'].includes(v)?tag(text(v),tone(v)):text(v)),
      col('Version','Version'),col('Previous','PreviousVersion'),col('Code','ErrorCode'),col('Rule ID','RuleId'),
      col('Record','Record'),col('Log','Log')],{filters:[['Event area',r=>r.Area],['Operational result',r=>r.Outcome],['Operational log',r=>r.Log]],
      sub:'Selected scan, security control, update and configuration events. A past event may no longer describe the active state.'}));
    showDetectionEvents(detections);
    showTextEvents(r);
    showLogDigests(r);
    main.append(hint('Analysis covers selected Microsoft Defender events only. Samples from separate files stay separate. Totals can include duplicate exports of the same event.'));
  }
