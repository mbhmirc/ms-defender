// Shared by the two in-memory assemblies. These checks are lexical.
// Never open, enumerate or resolve a stream or path named in evidence.
namespace DefenderEvidence
{
    using System;
#if LIVE_READER
    internal static class FileScopeNames
#else
    internal static class NativeIoNames
#endif
    {
        static readonly char[] Invalid={'/','?','*','|','"','<','>'};
        static bool Segment(string part)
        {
            return part.Length>0 && part[part.Length-1]!=' ' && part[part.Length-1]!='.';
        }
        internal static bool Valid(string path)
        {
            if (path.Length==0 || path.Length>32768 || path.IndexOfAny(Invalid)>=0) return false;
            foreach (char c in path) if (c<32) return false;
            int first=path.IndexOf(':');
            if (first>=0)
            {
                if (first<=path.LastIndexOf('\\')) return false;
                string[] fields=path.Substring(first+1).Split(':');
                if (fields.Length>2 || (fields.Length==2 && !String.Equals(fields[1],"$DATA",StringComparison.OrdinalIgnoreCase)))
                    return false;
                if (fields[0].Length!=0?!Segment(fields[0]):fields.Length!=2) return false;
                path=path.Substring(0,first);
            }
            foreach (var name in path.Split('\\')) if (!Segment(name)) return false;
            return true;
        }
    }
}
