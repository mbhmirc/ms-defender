  function showSignatureHistory(r) {
    const data=r.CABIntelligence.SignatureHistory,sources=arr(data.Sources),attempts=arr(data.Attempts);
    const files=arr(data.Files),components=arr(data.Components),context=arr(data.Context);
    const src=new Map(sources.map(x=>[x.Id,x])),byId=new Map(attempts.map(x=>[x.Id,x]));
    const outcomes=name=>attempts.filter(x=>x.Outcome===name).length;
    const count=(rows,key)=>rows.reduce((n,x)=>n+(number(x[key])??0),0);
    const incomplete=outcomes('Incomplete'),failed=outcomes('Failed'),conflict=outcomes('Conflict');
    const changed=count(attempts,'Downgrades'),disagree=count(attempts,'Mismatches');
    const loss=count(sources,'LongLines')+count(sources,'Malformed'),omitted=count(sources,'ContextOmitted');
    const limited=sources.filter(x=>['Sampled','Failed'].includes(x.Status)).length;
    main.append(el('div','metrics',
      kpi('Recorded attempts',fmt(attempts.length),fmt(sources.length)+' logs including copies','updates'),
      kpi('Reported updates',fmt(outcomes('Updated')),fmt(failed)+' with explicit failures','events',failed?'warn':''),
      kpi('Need review',fmt(incomplete+conflict+outcomes('Unconfirmed')),fmt(incomplete)+' incomplete · '+fmt(conflict)+' conflicting','alert'),
      kpi('Version checks',fmt(count(attempts,'Validated')),fmt(changed)+' downgrades · '+fmt(disagree)+' mismatches','diagnostics',changed||disagree?'warn':'')));
    if(limited||loss||omitted) main.append(notice(fmt(limited)+' logs limited or unreadable · '+fmt(loss)+' damaged or overlong lines · '+fmt(omitted)+' context lines omitted.'));
    if(data.IncludesContext) main.append(notice('Local context is enabled. Command lines and package locations can be sensitive. Keep this report and its exports private.'));
    const selection=el('div'),target=el('div');
    let tables=[];
    const inspect=x=>{
      const s=src.get(x.SourceId)||{};
      detail('Update attempt #'+text(x.Id),
        group('Recorded outcome',descriptions([['Result',x.Outcome],['Start UTC',x.StartUtc],['End UTC',x.EndUtc],['Seconds',x.Seconds],
          ['Product',x.Product],['Product ID',x.ProductId],['Status',x.ProductStatus],['Engine',x.EngineVersion],
          ['Stub',x.StubVersion],['Command stub',x.CommandStub],['Payload',x.PayloadVersion],
          ['Windows Update marker',x.WindowsUpdateStub],['Administrator',x.Administrator]])),
        group('Package',descriptions([['Discovered',x.Package],['Reported result',x.ResultPackage],
          ['Discovery ID',x.PackageId],['Update ID',x.UpdateId],['Location change recorded',x.LocationChanged],
          ['Signature source recorded',x.SignaturesUpdated],['Delta failure flag',x.DeltaFailure],['BDD failure flag',x.BddFailure],
          ['First error code',x.ErrorCode],['Warnings',x.Warnings],['Clock issue',x.ClockIssue],
          ['Partial',x.Partial],['Conflict',x.Conflict],['Downgrades',x.Downgrades],['Mismatches',x.Mismatches]])),
        group('Source evidence',descriptions([['Member',s.File],['Source SHA-256',s.Sha256],['Start line',x.StartLine],
          ['Success line',x.SuccessLine],['Failure line',x.FailureLine],['End line',x.EndLine],['Last line',x.LastLine]])),
        button('Focus this attempt',()=>{dialog.close();focus(x.Id);selection.scrollIntoView({block:'start'});}));
    };
    const link=col('Attempt','AttemptId',id=>byId.has(id)?button('#'+id,()=>inspect(byId.get(id)),'link'):text(id),true);
    function focus(id) {
      for(const t of tables) t.dispose?.();
      const pick=rows=>id==null?rows:rows.filter(x=>x.AttemptId===id);
      selection.replaceChildren(id==null?hint('Showing components and files from all attempts.'):
        el('div','line',hint('Showing records from attempt #'+id),button('Show all attempts',()=>focus(null))));
      tables=[grid('Signature components',pick(components),[
        link,col('Component','Component'),col('Installed','Installed'),col('Target','Target'),col('Original','Original'),
        col('Updated','Updated'),col('Change','Change'),col('Check',x=>x.Mismatch?'Mismatch':x.ValidationLine?'Compared':'No pair'),
        numCol('Inventory line','InventoryLine'),numCol('Target line','TargetLine'),numCol('Validation line','ValidationLine'),
        col('Recorded digest','Sha256',null,false,'path')],
        {size:9,filters:[['Component type',x=>x.Component],['Version change',x=>x.Change],['Version check',x=>x.Mismatch?'Mismatch':x.ValidationLine?'Compared':'No pair']],
          sub:'Checks compare the original and updated pair with available inventory and targets. Empty labels indicate missing evidence.'}),
        grid('Package files',pick(files),[link,col('Stage','Stage'),col('File','Name',null,false,'path'),col('Version','Version'),
          col('From','FromVersion'),col('To','ToVersion'),numCol('Line','Line'),col('Recorded digest','Sha256',null,false,'path')],
          {size:8,filters:[['Package stage',x=>x.Stage]],sub:'A file can appear at several stages. Recorded digests have not been verified against package bytes.'})];
      if(context.length) tables.push(grid('Private update context',pick(context),[link,col('Stage','Stage'),numCol('Line','Line'),col('Text','Text',null,false,'path')],
        {size:8,filters:[['Context stage',x=>x.Stage]],sub:'From explicitly included private log lines.'}));
      target.replaceChildren(...tables);
    }
    main.append(grid('Update attempts',attempts,[
      numCol('Attempt','Id'),openCol('Outcome','Outcome',inspect),col('Start UTC','StartUtc'),col('End UTC','EndUtc'),numCol('Seconds','Seconds'),
      col('Package','Package'),col('Stub','StubVersion'),col('Product status','ProductStatus'),col('Engine','EngineVersion'),
      numCol('Stages','PhaseCount'),numCol('Pairs','Validated'),numCol('Downgrades','Downgrades'),numCol('Mismatches','Mismatches'),
      numCol('Delta flag','DeltaFailure'),numCol('BDD flag','BddFailure'),col('Error','ErrorCode'),numCol('Warnings','Warnings'),
      numCol('Source','SourceId'),numCol('Start line','StartLine'),numCol('End line','EndLine')],
      {sort:2,size:10,filters:[['Update outcome',x=>x.Outcome],['Update package',x=>x.Package],['Update copy',x=>src.get(x.SourceId)?.Copy]],
        sub:'Select an outcome to inspect or focus that attempt. Updated requires a recorded success. Zero flags alone cannot establish success or current protection.'}),
      selection,target,
      grid('Update log sources',sources,[numCol('Source','Id'),col('File','File'),col('Copy','Copy'),col('Status','Status'),col('Limit','Limit'),
        numCol('Lines','Lines'),numCol('Attempts','Attempts'),numCol('Long','LongLines'),numCol('Damaged','Malformed'),numCol('Unclassified','Ignored'),
        numCol('Warnings','WarningLines'),numCol('Context omitted','ContextOmitted'),numCol('Duplicate of','DuplicateOf'),col('SHA-256','Sha256',null,false,'path')],
        {sub:'Byte-identical copies contribute once. Different logs can include overlapping attempts. Review these as recorded observations.'}));
    focus(null);
  }
