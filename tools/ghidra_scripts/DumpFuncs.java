import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.io.*;

public class DumpFuncs extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = getScriptArgs().length > 0 ? getScriptArgs()[0] : "D:/gh/out/functions.txt";
        FunctionManager fm = currentProgram.getFunctionManager();
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        int n = 0;
        for (Function f : fm.getFunctions(true)) {
            long ea = f.getEntryPoint().getOffset();
            pw.printf("%08x,%d,%s%n", ea, f.getBody().getNumAddresses(), f.getName());
            n++;
        }
        pw.close();
        println("DumpFuncs: " + n + " functions -> " + out);
    }
}
