import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import java.io.*;
import java.util.regex.*;

public class DumpStrings extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args.length > 0 ? args[0] : "D:/gh/out/strings.txt";
        String pat = args.length > 1 ? args[1] : ".";
        Pattern rx = Pattern.compile(pat, Pattern.CASE_INSENSITIVE);
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        Listing lst = currentProgram.getListing();
        DataIterator di = lst.getDefinedData(true);
        int n = 0;
        while (di.hasNext() && !monitor.isCancelled()) {
            Data d = di.next();
            if (!d.isDefined()) continue;
            String v = null;
            try { v = d.getValue() == null ? null : d.getValue().toString(); } catch (Exception e) { }
            if (v == null) continue;
            if (!rx.matcher(v).find()) continue;
            Address a = d.getAddress();
            StringBuilder sb = new StringBuilder();
            sb.append(String.format("%08x\t%s\t", a.getOffset(), v.replace('\n', ' ')));
            ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(a);
            int cnt = 0;
            while (ri.hasNext()) {
                Reference r = ri.next();
                Address from = r.getFromAddress();
                Function f = lst.getFunctionContaining(from);
                sb.append(String.format("<- %s%s @ %08x", r.getReferenceType(), (f != null ? " [" + f.getName() + "@" + Long.toHexString(f.getEntryPoint().getOffset()) + "]" : ""), from.getOffset()));
                cnt++;
                if (cnt > 12) break;
            }
            pw.println(sb.toString());
            n++;
        }
        pw.close();
        println("DumpStrings: " + n + " matches -> " + out);
    }
}
