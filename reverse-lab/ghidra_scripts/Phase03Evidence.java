// Phase03Evidence.java - targeted H3C AC Phase 03 evidence index.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

public class Phase03Evidence extends ghidra.app.script.GhidraScript {
    private static final Pattern STRINGS = Pattern.compile("(?i)(A200|H100|H200|\\bEI\\b|APDB|WTP|product|series|model|mini|roam|kick|hostname|configure)");
    private static final Pattern HITS = Pattern.compile("(?i)(2cc8|11720|fdf7|fdfa|a200|0x0*68|0x0*a4|0x0*ac)");
    private final Map<String,Function> candidates = new TreeMap<>();
    private final Map<String,Set<String>> reasons = new TreeMap<>();

    private static String clean(String s) {
        if (s == null) return "";
        return s.replace("\\","\\\\").replace("\t","\\t").replace("\r","\\r").replace("\n","\\n");
    }
    private void add(Function f, String why) {
        if (f == null) return;
        String k = f.getEntryPoint().toString();
        candidates.put(k,f);
        reasons.computeIfAbsent(k,x -> new TreeSet<>()).add(why);
    }
    private boolean wanted(long v) {
        long a = v == Long.MIN_VALUE ? Long.MAX_VALUE : Math.abs(v);
        return a == 0x2cc8L || a == 11720L || v == 0xfdf7L || v == 0xfdfaL ||
               a == 0x68L || a == 0xa4L || a == 0xacL;
    }
    private boolean memoryOp(String s) {
        String m = s.toLowerCase(Locale.ROOT);
        return m.startsWith("lw") || m.startsWith("sw") || m.startsWith("ld") ||
            m.startsWith("sd") || m.startsWith("lb") || m.startsWith("sb") ||
            m.startsWith("lh") || m.startsWith("sh") || m.startsWith("ldr") ||
            m.startsWith("str") || m.startsWith("load") || m.startsWith("store");
    }

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) throw new IOException("Pass output directory as the first script argument");
        File dir = new File(args[0]);
        if (!dir.exists() && !dir.mkdirs()) throw new IOException("Cannot create " + dir);

        File overview = new File(dir,"phase03-index.txt");
        File stringFile = new File(dir,"strings-xrefs.tsv");
        File accessFile = new File(dir,"field-accesses.tsv");
        File functionFile = new File(dir,"candidate-functions.tsv");
        File decompFile = new File(dir,"decompiler-hit-index.tsv");

        try (
          PrintWriter ov = new PrintWriter(new OutputStreamWriter(new FileOutputStream(overview),StandardCharsets.UTF_8));
          PrintWriter so = new PrintWriter(new OutputStreamWriter(new FileOutputStream(stringFile),StandardCharsets.UTF_8));
          PrintWriter ao = new PrintWriter(new OutputStreamWriter(new FileOutputStream(accessFile),StandardCharsets.UTF_8));
          PrintWriter fo = new PrintWriter(new OutputStreamWriter(new FileOutputStream(functionFile),StandardCharsets.UTF_8));
          PrintWriter dco = new PrintWriter(new OutputStreamWriter(new FileOutputStream(decompFile),StandardCharsets.UTF_8))
        ) {
            Program p = currentProgram;
            Listing listing = p.getListing();
            FunctionManager fm = p.getFunctionManager();

            ov.println("H3C AC Phase 03 evidence index");
            ov.println("Program: " + p.getName());
            ov.println("Language: " + p.getLanguage().getLanguageID());
            ov.println("Compiler: " + p.getCompilerSpec().getCompilerSpecID());
            ov.println("Image base: " + p.getImageBase());
            ov.println("Functions: " + fm.getFunctionCount());
            ov.println("Targets: ctx+0x2CC8; WTP+0x68/+0xA4/+0xAC; selectors 0xFDF7/0xFDFA; A200/EI/APDB/product strings");
            ov.println("Artifact policy: exports indexes only; no ELF, firmware, Ghidra project or decompiled source.");
            ov.println("\n[Memory blocks]");
            for (MemoryBlock b : p.getMemory().getBlocks())
                ov.println(b.getName()+"\t"+b.getStart()+"\t"+b.getEnd()+"\t"+b.getSize());

            so.println("string_address\tdata_type\tstring_repr\txref_from\txref_type\tfunction_entry\tfunction_name");
            DataIterator di = listing.getDefinedData(true);
            while (di.hasNext() && !monitor.isCancelled()) {
                Data data = di.next();
                String repr;
                try { repr = data.getDefaultValueRepresentation(); } catch (Exception e) { continue; }
                if (repr == null || repr.length() > 256 || !STRINGS.matcher(repr).find()) continue;
                String type = data.getDataType() == null ? "" : data.getDataType().getName();
                ReferenceIterator refs = p.getReferenceManager().getReferencesTo(data.getAddress());
                boolean found = false;
                while (refs.hasNext()) {
                    Reference r = refs.next();
                    Function f = fm.getFunctionContaining(r.getFromAddress());
                    so.println(data.getAddress()+"\t"+clean(type)+"\t"+clean(repr)+"\t"+r.getFromAddress()+"\t"+
                        clean(r.getReferenceType().toString())+"\t"+(f == null ? "" : f.getEntryPoint())+"\t"+
                        (f == null ? "" : clean(f.getName())));
                    if (f != null) add(f,"string-xref:"+data.getAddress()+":"+repr);
                    found = true;
                }
                if (!found) so.println(data.getAddress()+"\t"+clean(type)+"\t"+clean(repr)+"\t\t\t\t");
            }

            ao.println("instruction_address\tfunction_entry\tfunction_name\tmnemonic\toperand_index\tscalar\tinstruction");
            InstructionIterator ii = listing.getInstructions(true);
            while (ii.hasNext() && !monitor.isCancelled()) {
                Instruction ins = ii.next();
                Function f = fm.getFunctionContaining(ins.getAddress());
                for (int op=0; op<ins.getNumOperands(); op++) {
                    Object[] objects = ins.getOpObjects(op);
                    if (objects == null) continue;
                    for (Object obj : objects) {
                        if (!(obj instanceof Scalar)) continue;
                        Scalar sc = (Scalar)obj;
                        long sv = sc.getSignedValue(), uv = sc.getUnsignedValue();
                        if (!wanted(sv) && !wanted(uv)) continue;
                        String mnemonic = ins.getMnemonicString();
                        long abs = sv == Long.MIN_VALUE ? Long.MAX_VALUE : Math.abs(sv);
                        boolean rec = abs==0x68L || abs==0xa4L || abs==0xacL || uv==0x68L || uv==0xa4L || uv==0xacL;
                        if (rec && !memoryOp(mnemonic)) continue;
                        String scalar = "signed="+sv+",unsigned=0x"+Long.toHexString(uv);
                        ao.println(ins.getAddress()+"\t"+(f==null?"":f.getEntryPoint())+"\t"+
                          (f==null?"":clean(f.getName()))+"\t"+clean(mnemonic)+"\t"+op+"\t"+
                          clean(scalar)+"\t"+clean(ins.toString()));
                        if (f != null) add(f,"scalar:"+scalar+"@"+ins.getAddress());
                    }
                }
            }

            fo.println("entry\tname\tbody_start\tbody_end\tbody_bytes\treasons");
            for (Map.Entry<String,Function> e : candidates.entrySet()) {
                Function f=e.getValue();
                fo.println(f.getEntryPoint()+"\t"+clean(f.getName())+"\t"+f.getBody().getMinAddress()+"\t"+
                  f.getBody().getMaxAddress()+"\t"+f.getBody().getNumAddresses()+"\t"+
                  clean(String.join(" | ",reasons.get(e.getKey()))));
            }

            dco.println("entry\tname\tstatus\tmatching_c_lines\tmatched_tokens");
            DecompInterface decomp = new DecompInterface();
            decomp.toggleCCode(true);
            decomp.toggleSyntaxTree(false);
            if (!decomp.openProgram(p)) dco.println("ERROR\t\topenProgram failed\t\t");
            else {
                for (Map.Entry<String,Function> e : candidates.entrySet()) {
                    if (monitor.isCancelled()) break;
                    Function f=e.getValue();
                    monitor.setMessage("Indexing decompiler output: "+f.getName());
                    DecompileResults result=decomp.decompileFunction(f,20,monitor);
                    if (!result.decompileCompleted() || result.getDecompiledFunction()==null) {
                        dco.println(f.getEntryPoint()+"\t"+clean(f.getName())+"\tfailed-or-timeout\t\t");
                        continue;
                    }
                    String[] lines=result.getDecompiledFunction().getC().split("\\R");
                    StringBuilder lineNums=new StringBuilder();
                    Set<String> tokens=new TreeSet<>();
                    for (int n=0;n<lines.length;n++) {
                        java.util.regex.Matcher m=HITS.matcher(lines[n]);
                        if (!m.find()) continue;
                        if (lineNums.length()>0) lineNums.append(",");
                        lineNums.append(n+1);
                        do { tokens.add(m.group()); } while (m.find());
                    }
                    dco.println(f.getEntryPoint()+"\t"+clean(f.getName())+"\tcompleted\t"+
                      lineNums+"\t"+clean(String.join(",",tokens)));
                }
            }
            decomp.dispose();
            ov.println("\nCandidate functions: "+candidates.size());
            ov.println("Decompiler results contain line-number/token indexes only, not source lines.");
            ov.println("Generated UTC: "+new Date());
        }
    }
}
