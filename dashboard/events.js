  function eventSelection(r) {
    return r.SupportBundle?.Activity||r.Endpoint?.Activity;
  }
  function eventJump(review) {
    if(!review) return;
    main.append(panel(head('Event review',fmt(review.Detections)+' detections · '+fmt(review.CompletedScans)+
      ' completed scans · '+fmt(review.Unpaired)+' unpaired or ambiguous groups'+(review.Limited?' · Limited sample':''),
      button('Review events',()=>go('events'),'','next'))));
  }
  function eventReview(r) {
    const data=eventSelection(r),incidents=arr(data.Incidents),ops=arr(data.Events);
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
    if(ops.length) main.append(grid('Operational history',ops,[
      col('Time (UTC)','Timestamp',display),col('ID','Id'),col('Area','Area'),
      col('Result','Outcome',v=>['Update failed','Failure','Disabled','Stopped'].includes(v)?tag(text(v),tone(v)):text(v)),
      col('Version','Version'),col('Previous','PreviousVersion'),col('Code','ErrorCode'),col('Rule ID','RuleId'),
      col('Record','Record'),col('Log','Log')],{filters:[['Event area',r=>r.Area],['Operational result',r=>r.Outcome],['Operational log',r=>r.Log]],
      sub:'Selected scan, security control, update and configuration events. A past event may no longer describe the active state.'}));
    showDetectionEvents(detections);
    main.append(hint('Analysis covers selected Microsoft Defender events only. Samples from separate files stay separate. Totals can include duplicate exports of the same event.'));
  }
