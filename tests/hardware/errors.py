# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import traceback

def exception_record(error):
    chain=[];seen=set();current=error
    while current is not None and id(current) not in seen:
        seen.add(id(current));item={'type':type(current).__name__,'message':str(current)}
        for key in ('errno','stage','details'):
            value=getattr(current,key,None)
            if value is not None:item[key]=value
        chain.append(item);current=current.__cause__ if current.__cause__ is not None else current.__context__
    return {'error':str(error),'type':type(error).__name__,'exception_chain':chain,'traceback':''.join(traceback.format_exception(type(error),error,error.__traceback__))[-12000:]}
class DiagnosticError(RuntimeError):
    def __init__(self,stage,message,details):self.stage=stage;self.details=details;super().__init__(message)
