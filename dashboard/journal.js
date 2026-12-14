  function validArchiveJournals(report){
    const bundle=report.SupportBundle,data=bundle?.Inspection?.Journals,manifest=report.CABIntelligence?.Manifest?.Files;
    if(!Array.isArray(data)||data.length>4096||!Array.isArray(bundle.Files)||!Array.isArray(manifest))return false;
    // Fold one code point at a time. Full-word lowercasing changes
    // word-final Greek sigma, and some uppercase mappings expand.
    const fold=v=>Array.from(v,c=>{
      const upper=c.toUpperCase();
      return upper.length===c.length&&c!=='\u0131'&&c!=='\u017f'?upper:c;
    }).join('');
    function members(entries){
      if(entries.length>4096)return null;
      const map=new Map();
      for(const m of entries){
        if(!m||typeof m.File!=='string'||!m.File)return null;
        if(!/-(?:wal|shm)$/i.test(m.File))continue;
        if(m.Parser!=='File metadata')return null;
        if(map.has(fold(m.File)))return null;
        map.set(fold(m.File),m);
      }
      return map;
    }
    const staged=members(bundle.Files),archive=members(manifest);
    if(!staged||!archive||staged.size!==archive.size)return false;
    for(const [key,x] of archive){
      const other=staged.get(key);
      if(other?.File!==x.File||!Number.isSafeInteger(x.Bytes)||x.Bytes!==other.Bytes||x.Sha256!==other.Sha256)return false;
      if(x.Sha256===null){
        if(other.Status==='Empty'?x.Bytes!==0:other.Status!=='Over limit'||x.Bytes<=0)return false;
        staged.delete(key);
      }else if(!matches(x.File,x.Sha256,x.Bytes))return false;
    }
    const available=new Set([...staged.values()].filter(x=>/-wal$/i.test(x.File)).map(x=>x.File));
    function matches(file,hash,bytes){
      return typeof file==='string'&&file.length<=1024&&!/[\r\n\0]/.test(file)&&typeof hash==='string'&&/^[A-F0-9]{64}$/.test(hash)&&
        Number.isSafeInteger(bytes)&&bytes>0&&bytes<=536870912&&[staged,archive].every(index=>{
          const m=index.get(fold(file));
          return m?.File===file&&m.Sha256===hash&&m.Bytes===bytes;
        });
    }
    const nat=v=>Number.isSafeInteger(v)&&v>=0;
    const logCopies=new Map(),indexCopies=new Map();
    function same(map,key,fields,record){
      const prior=map.get(key);
      if(!prior)map.set(key,record);
      return !prior||fields.every(k=>prior[k]===record[k]);
    }
    for(const x of data){
      if(!x||!available.delete(x.SourceFile)||!matches(x.SourceFile,x.SourceHash,x.Bytes))return false;
      if(!same(logCopies,x.SourceHash,['Bytes','State','ChecksumOrder','PageSize','Frames','VerifiedFrames','Commits',
          'LastCommit','DatabasePages','UniquePages','TrailingBytes'],x))return false;
      const sibling=staged.get(fold(x.SourceFile.slice(0,-4))+'-SHM'),status=x.IndexState;
      if(sibling&&!same(indexCopies,x.SourceHash+x.IndexHash,['IndexBytes','IndexState','IndexFrame','IndexPages','Backfill','Mapped'],x))return false;
      if(sibling?x.IndexFile!==sibling.File||!matches(x.IndexFile,x.IndexHash,x.IndexBytes):
          x.IndexFile!==null||x.IndexHash!==null||x.IndexBytes!==null)return false;
      const read=x.Frames!==null;
      if(!read){
        if(x.Bytes<32?x.State!=='Short header':!['Unknown format','Unsupported version','Page size','Header checksum'].includes(x.State))return false;
        if(!['VerifiedFrames','Commits','LastCommit','PageSize','DatabasePages','UniquePages','TrailingBytes','ChecksumOrder'].every(k=>x[k]===null))return false;
      }else{
        const width=x.PageSize+24;
        if(!['Frames','VerifiedFrames','Commits','LastCommit','UniquePages','TrailingBytes','PageSize'].every(k=>nat(x[k]))||
            x.Bytes<32||x.PageSize<512||x.PageSize>65536||(x.PageSize&(x.PageSize-1))||
            !['Little','Big'].includes(x.ChecksumOrder)||x.Frames!==Math.floor((x.Bytes-32)/width)||
            x.TrailingBytes!==(x.Bytes-32)%width||x.VerifiedFrames>x.Frames||x.UniquePages>x.VerifiedFrames||
            !!x.UniquePages!==!!x.VerifiedFrames||x.Commits>x.LastCommit||x.LastCommit>x.VerifiedFrames||
            !!x.Commits!==!!x.LastCommit||(x.Commits?(!nat(x.DatabasePages)||!x.DatabasePages||x.DatabasePages>=4294967295):x.DatabasePages!==null))return false;
        if(x.Frames===x.VerifiedFrames?x.State!==(x.TrailingBytes?'Partial tail':'Verified'):
            !['Frame checksum','Salt change','Page number'].includes(x.State))return false;
      }
      if((status==='Absent')!==!sibling||(status==='Not checked')!==(!!sibling&&!read)||
          (status==='Index length')!==(!!sibling&&read&&(x.IndexBytes<32768||x.IndexBytes%32768!==0)))return false;
      if(['Absent','Not checked','Index length','Index format','Header copies','Index checksum','Index capacity',
          'Backfill count','Different journal'].includes(status)){
        if(!['IndexFrame','IndexPages','Backfill','Mapped'].every(k=>x[k]===null))return false;
        continue;
      }
      if(!['IndexFrame','IndexPages','Backfill'].every(k=>nat(x[k]))||x.IndexPages>=4294967295||
          x.IndexFrame>x.IndexBytes/32768*4096-34||x.Backfill>x.IndexFrame)return false;
      if(!x.IndexFrame||x.IndexFrame>x.VerifiedFrames){
        if(x.Mapped!==null||status!==(x.IndexFrame?'Beyond prefix':'Empty index'))return false;
        continue;
      }
      if(!nat(x.Mapped)||x.Mapped>x.IndexFrame)return false;
      if(x.Mapped<x.IndexFrame){if(status!=='Page map')return false;continue;}
      if(status==='Backfill boundary'){
        if(!x.Backfill||x.Backfill===x.LastCommit||x.VerifiedFrames<=x.Commits)return false;
        continue;
      }
      if(status==='Commit mismatch')continue;
      if(x.Backfill>0&&x.Backfill<x.IndexFrame&&x.Commits<(x.IndexFrame===x.LastCommit?2:3))return false;
      if(!x.IndexPages||x.IndexFrame>x.LastCommit||(x.IndexFrame===x.LastCommit?
          status!=='Last commit'||x.IndexPages!==x.DatabasePages:status!=='Earlier commit'||x.Commits<2))return false;
    }
    return !available.size;
  }
  function showArchiveJournals(rows){
    if(!rows.length)return;
    const inspect=x=>detail(x.SourceFile,
      group('Saved journal',descriptions([['Result',x.State],['Member',x.SourceFile],['SHA-256',x.SourceHash],['Bytes',x.Bytes],
        ['Page size',x.PageSize],['Checksum order',x.ChecksumOrder],['Whole frames',x.Frames],['Verified prefix',x.VerifiedFrames],
        ['Trailing bytes',x.TrailingBytes],['Distinct pages',x.UniquePages],['Commit markers',x.Commits],
        ['Last commit frame',x.LastCommit||null],['Database pages at commit',x.DatabasePages]])),
      group('Companion index',descriptions([['Comparison',x.IndexState],['Member',x.IndexFile],['SHA-256',x.IndexHash],
        ['Bytes',x.IndexBytes],['Commit frame',x.IndexFrame],['Page count',x.IndexPages],['Backfilled frames',x.Backfill],['Mapped pages',x.Mapped]])),
      hint('Only the consecutive valid prefix is counted. Old frames can remain after a checkpoint. Snapshots can differ in time. Matching checksums do not authenticate the content or describe any threat.'));
    main.append(grid('SQLite journals',rows,[openCol('Journal','SourceFile',inspect),col('Prefix status','State'),
      numCol('Verified frames','VerifiedFrames'),numCol('Whole frames','Frames'),numCol('Commit markers','Commits'),
      numCol('Last commit','LastCommit'),col('Index result','IndexState'),numCol('Index frame','IndexFrame'),
      numCol('Mapped pages','Mapped'),numCol('Backfilled','Backfill'),numCol('Distinct pages','UniquePages'),
      numCol('Page size','PageSize'),numCol('Database pages','DatabasePages'),numCol('Index pages','IndexPages'),
      numCol('Trailing bytes','TrailingBytes'),col('Checksum order','ChecksumOrder'),numCol('Journal bytes','Bytes'),
      numCol('Index bytes','IndexBytes'),col('Index','IndexFile'),col('Journal SHA-256','SourceHash'),col('Index SHA-256','IndexHash')],
      {size:6,filters:[['Journal result',x=>x.State],['Index comparison',x=>x.IndexState]],
        sub:'Select a journal to inspect its last commit and companion index. Only structure and checksums are reviewed. No database rows are opened or exported.'}));
  }
