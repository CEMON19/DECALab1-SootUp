package analysis.exercise2;

import analysis.FileStateFact;
import analysis.ForwardAnalysis;
import analysis.VulnerabilityReporter;
import analysis.FileStateFact.FileState;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import sootup.core.jimple.basic.LValue;
import sootup.core.jimple.basic.Local;
import sootup.core.jimple.basic.Value;
import sootup.core.jimple.common.expr.AbstractInvokeExpr;
import sootup.core.jimple.common.expr.JSpecialInvokeExpr;
import sootup.core.jimple.common.expr.JVirtualInvokeExpr;
import sootup.core.jimple.common.stmt.JAssignStmt;
import sootup.core.jimple.common.stmt.JInvokeStmt;
import sootup.core.jimple.common.stmt.JReturnVoidStmt;
import sootup.core.jimple.common.stmt.Stmt;
import sootup.core.signatures.MethodSignature;
import sootup.java.core.JavaSootMethod;

import javax.annotation.Nonnull;

public class TypeStateAnalysis extends ForwardAnalysis<Set<FileStateFact>> {

	public TypeStateAnalysis(@Nonnull JavaSootMethod method, @Nonnull VulnerabilityReporter reporter) {
		super(method, reporter);
	    // System.out.println(method.getBody());
	}

	@Override
	protected void flowThrough(@Nonnull Set<FileStateFact> in, @Nonnull Stmt stmt, @Nonnull Set<FileStateFact> out) {
		copy(in, out);
		MethodSignature currentMethodSig = method.getSignature();
		if(stmt.containsInvokeExpr()){
			AbstractInvokeExpr invokeExpr = stmt.getInvokeExpr();
			if(invokeExpr instanceof JSpecialInvokeExpr){
				JSpecialInvokeExpr specialInvokeExpr = (JSpecialInvokeExpr) invokeExpr;
				if(specialInvokeExpr.getMethodSignature().getName().equals("<init>")){					
					FileStateFact stateFact = new FileStateFact(FileState.Init);
					stateFact.addAlias(specialInvokeExpr.getBase());
					out.add(stateFact);
				}
				
			}		
		if(invokeExpr instanceof JVirtualInvokeExpr){
			JVirtualInvokeExpr virtualInvokeExpr = (JVirtualInvokeExpr) invokeExpr;			
			String methodName = virtualInvokeExpr.getMethodSignature().getName();
			Value receiver = virtualInvokeExpr.getBase();
			for (FileStateFact fileStateFact : out) {
				if(fileStateFact.containsAlias(receiver)){
					if(methodName.equals("open")){
					fileStateFact.updateState(FileState.Open);
				}
				if(methodName.equals("close")){
					fileStateFact.updateState(FileState.Close);
				}
			}			
		}
		}				
	}
	if(stmt instanceof JAssignStmt)	{		
		LValue leftVLocal = ((JAssignStmt)stmt).getLeftOp();
		Value rightValue = ((JAssignStmt)stmt).getRightOp();
		Optional<FileStateFact> existingFact = out.stream().filter(fact -> fact.containsAlias(rightValue)).findFirst();		
		if(existingFact.isPresent()){
			existingFact.get().addAlias(leftVLocal);
		}
	}

	if(stmt instanceof JReturnVoidStmt){
		boolean hasOpenFile = false;
		for(FileStateFact stateFact: out){
			if(stateFact.isOpened()){
				hasOpenFile=true;
				break;				
			}
		}
		if(hasOpenFile){
			this.reporter.reportVulnerability(currentMethodSig, stmt);
		}
	}
		prettyPrint(in, stmt, out);
	}

	@Nonnull
	@Override
	protected Set<FileStateFact> newInitialFlow() {
		// TODO: Implement your initialization here.
		// The following line may be just a place holder, check for yourself if
		// it needs some adjustments.
		return new HashSet<>();
	}

	@Override
	protected void copy(@Nonnull Set<FileStateFact> source, @Nonnull Set<FileStateFact> dest) {
		// TODO: Implement the copy function here.
		dest.clear();
		for (FileStateFact fsf : source) {
			dest.add(new FileStateFact(fsf));
		}
	}

	@Override
	protected void merge(@Nonnull Set<FileStateFact> in1, @Nonnull Set<FileStateFact> in2, @Nonnull Set<FileStateFact> out) {
		// TODO: Implement the merge function here.
		out.clear();
		for(FileStateFact fact:in1){
			out.add(new FileStateFact(fact));
		}

		for(FileStateFact fact:in2){
			out.add(new FileStateFact(fact));
		}
	}

}
