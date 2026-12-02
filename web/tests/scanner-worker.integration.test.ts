import {afterAll,beforeAll,describe,expect,it} from "vitest";
import JSZip from "jszip";

type WorkerMessage={type:string;message?:string;result?:{findings:{algorithm:string}[];diagnostics:{code:string}[];filesScanned:number}};
type WorkerHarness={onmessage:((event:MessageEvent<{type:string;buffer:ArrayBuffer}>)=>void)|null;postMessage:(message:WorkerMessage)=>void};
let harness:WorkerHarness;
const originalSelf=Object.getOwnPropertyDescriptor(globalThis,"self");

beforeAll(async()=>{
  const messages:WorkerMessage[]=[];
  harness={onmessage:null,postMessage:(message)=>{messages.push(message);}};
  Object.defineProperty(globalThis,"self",{configurable:true,value:harness});
  await import("../src/scanner.worker");
  (globalThis as typeof globalThis & {__sustumMessages?:WorkerMessage[]}).__sustumMessages=messages;
});
afterAll(()=>{
  if(originalSelf)Object.defineProperty(globalThis,"self",originalSelf);
  else delete (globalThis as typeof globalThis & {self?:unknown}).self;
  delete (globalThis as typeof globalThis & {__sustumMessages?:WorkerMessage[]}).__sustumMessages;
});

function messages():WorkerMessage[]{return (globalThis as typeof globalThis & {__sustumMessages:WorkerMessage[]}).__sustumMessages;}
async function archive(entries:Array<{name:string;data:string|Uint8Array;unixPermissions?:number}>):Promise<ArrayBuffer>{
  const zip=new JSZip();
  for(const entry of entries)zip.file(entry.name,entry.data,{unixPermissions:entry.unixPermissions});
  return zip.generateAsync({type:"arraybuffer",platform:"UNIX",compression:"DEFLATE",compressionOptions:{level:9}});
}
function patchName(buffer:ArrayBuffer,from:string,to:string):ArrayBuffer{
  if(from.length!==to.length)throw new Error("ZIP name patch must preserve byte length");
  const bytes=new Uint8Array(buffer),a=new TextEncoder().encode(from),b=new TextEncoder().encode(to);
  let hits=0;
  for(let i=0;i<=bytes.length-a.length;i++){
    let match=true;for(let j=0;j<a.length;j++)if(bytes[i+j]!==a[j]){match=false;break;}
    if(match){bytes.set(b,i);hits++;i+=a.length-1;}
  }
  if(hits<2)throw new Error("Expected ZIP local and central filename records");
  return bytes.buffer;
}
async function scan(buffer:ArrayBuffer):Promise<WorkerMessage>{
  messages().length=0;
  if(!harness.onmessage)throw new Error("Scanner worker did not register onmessage");
  harness.onmessage({data:{type:"scan",buffer}} as MessageEvent<{type:string;buffer:ArrayBuffer}>);
  await new Promise(resolve=>setTimeout(resolve,0));
  for(let attempt=0;attempt<200;attempt++){
    const terminal=[...messages()].reverse().find(message=>message.type==="complete"||message.type==="error");
    if(terminal)return terminal;
    await new Promise(resolve=>setTimeout(resolve,5));
  }
  throw new Error("Worker did not finish within test timeout");
}

describe("browser ZIP scanner integration",()=>{
  it("scans a real ZIP and reports source indicators",async()=>{
    const result=await scan(await archive([{name:"src/crypto.js",data:'const kem = mlkem768.encapsulate(publicKey);\ncrypto.generateKeyPairSync("rsa", {});'}]));
    expect(result.type).toBe("complete");
    expect(result.result?.filesScanned).toBe(1);
    expect(result.result?.findings.map(f=>f.algorithm)).toEqual(expect.arrayContaining(["ML-KEM","RSA"]));
  });

  it("rejects traversal names from the ZIP directory before extraction",async()=>{
    const safe=await archive([{name:"good.js",data:"const x = 1;"}]);
    const hostile=patchName(safe,"good.js","../x.js");
    const result=await scan(hostile);
    expect(result.type).toBe("complete");
    expect(result.result?.diagnostics.some(d=>d.code==="UNSAFE_PATH")).toBe(true);
    expect(result.result?.filesScanned).toBe(0);
  });

  it("rejects dot-segment path aliases before extraction",async()=>{
    const safe=await archive([{name:"safe.js",data:"const x = 1;"}]);
    const hostile=patchName(safe,"safe.js","./xx.js");
    const result=await scan(hostile);
    expect(result.type).toBe("complete");
    expect(result.result?.diagnostics.some(d=>d.code==="UNSAFE_PATH")).toBe(true);
    expect(result.result?.filesScanned).toBe(0);
  });

  it("rejects symbolic-link ZIP entries",async()=>{
    const result=await scan(await archive([{name:"link.js",data:"target",unixPermissions:0o120777}]));
    expect(result.type).toBe("complete");
    expect(result.result?.diagnostics.some(d=>d.code==="SYMLINK")).toBe(true);
    expect(result.result?.filesScanned).toBe(0);
  });

  it("rejects highly-compressible candidate files above the ratio threshold",async()=>{
    const payload=new Uint8Array(1536*1024).fill(65);
    const result=await scan(await archive([{name:"src/large.js",data:payload}]));
    expect(result.type).toBe("complete");
    expect(result.result?.diagnostics.some(d=>d.code==="COMPRESSION_RATIO")).toBe(true);
    expect(result.result?.filesScanned).toBe(0);
  });

  it("skips invalid UTF-8 source bytes with an explicit diagnostic",async()=>{
    const result=await scan(await archive([{name:"src/binary.js",data:new Uint8Array([0xff,0xfe,0xfa])}]));
    expect(result.type).toBe("complete");
    expect(result.result?.diagnostics.some(d=>d.code==="INVALID_UTF8")).toBe(true);
    expect(result.result?.filesScanned).toBe(0);
  });

  it("returns a structured error for malformed ZIP bytes",async()=>{
    const malformed=new Uint8Array([0,1,2,3,4,5,6,7]).buffer;
    const result=await scan(malformed);
    expect(result.type).toBe("error");
    expect(result.message).toMatch(/zip|central|end|invalid/i);
  });
});
