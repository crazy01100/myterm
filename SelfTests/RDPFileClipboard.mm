// Local, synthetic CLIPRDR peer. No system clipboard, user data or network.
#include "MyTermText.mm"
#include <CommonCrypto/CommonDigest.h>
#include <vector>
#include <unistd.h>
static size_t checks=0;
#define REQUIRE(t) do { if(!(t)) { fprintf(stderr,"failed at line %d\n",__LINE__); exit(1); } ++checks; } while(0)
using namespace Files;
static int parentFD;
static CliprdrClientContext channel{};
static CLIPRDR_FILE_CONTENTS_REQUEST pending{};
static uint32_t grants=0, failures=0, sent=0, requestedFormat=0;
static bool negotiated;
static CC_SHA256_CTX actual, expected;
static uint32_t sequence;
static void expectMessage(Op op, uint32_t value, uint32_t length, uint8_t* output=nullptr) {
    uint8_t h[13]{};
    REQUIRE(recv(parentFD,h,13,MSG_WAITALL)==13);
    REQUIRE(h[0]==op && get32(h+1)==sequence && get32(h+5)==value && get32(h+9)==length);
    if(length) REQUIRE(recv(parentFD,output,length,MSG_WAITALL)==length);
}
static void startJob(State state) {
    REQUIRE(!active());
    job.id=++sequence;
    job.state=state;
    job.revision=wire.revision;
    job.touch();
}
static void checkHash() {
    uint8_t a[32],b[32];
    CC_SHA256_Final(a,&actual); CC_SHA256_Final(b,&expected);
    REQUIRE(!std::memcmp(a,b,sizeof(a)));
}
static void beginHash() { CC_SHA256_Init(&actual); CC_SHA256_Init(&expected); }
static void acknowledge() {
    CLIPRDR_FORMAT_LIST_RESPONSE reply{};
    reply.common.msgFlags=CB_RESPONSE_OK;
    REQUIRE(!channel.ServerFormatListResponse(&channel,&reply));
}
static void offer() {
    CLIPRDR_FORMAT format{};
    format.formatId=0xc455; format.formatName=const_cast<char*>(descriptorName);
    CLIPRDR_FORMAT_LIST list{};
    list.numFormats=1;list.formats=&format;
    REQUIRE(!channel.ServerFormatList(&channel,&list));
}
static void receiveOffer(NSData* desc) {
    offer(); startJob(State::reviewing);
    pending={};
    REQUIRE(fromParent(Inspect,0,nullptr,0));
    REQUIRE(requestedFormat==0xc455);
    CLIPRDR_FORMAT_DATA_RESPONSE data{};
    data.common.msgFlags=CB_RESPONSE_OK;
    data.common.dataLen=static_cast<UINT32>(desc.length);
    data.requestedFormatData=static_cast<const BYTE*>(desc.bytes);
    REQUIRE(!channel.ServerFormatDataResponse(&channel,&data));
    REQUIRE(!pending.cbRequested); // name and size only
}
static void exercise(uint32_t length) {
    @autoreleasepool {
        const char* name="網路診斷.log";
        const auto utf8=reinterpret_cast<const uint8_t*>(name);
        startJob(State::choosing);
        REQUIRE(fromParent(Select,length,utf8,static_cast<uint32_t>(strlen(name))));
        REQUIRE(!begin(Command::copy,0,nil));
        acknowledge();
        REQUIRE(job.state==State::offered && !job.listed);
        CLIPRDR_FORMAT_DATA_REQUEST desc{};
        desc.requestedFormatId=descriptorID;
        REQUIRE(!channel.ServerFormatDataRequest(&channel,&desc) && job.listed);
        CLIPRDR_FILE_CONTENTS_REQUEST req{};
        req.dwFlags=FILECONTENTS_SIZE;req.cbRequested=8;req.streamId=901;
        REQUIRE(!channel.ServerFileContentsRequest(&channel,&req));
        req.dwFlags=FILECONTENTS_RANGE;
        req.cbRequested=65536;
        beginHash();sent=0;
        uint8_t data[block];
        while(sent<length){
            @autoreleasepool {
                req.nPositionLow=sent;
                REQUIRE(!channel.ServerFileContentsRequest(&channel,&req));
                REQUIRE(job.state==State::reading);
                while(job.state==State::reading){
                    uint8_t count[4];
                    const auto offset=job.cursor+static_cast<uint32_t>(job.buffer.length);
                    expectMessage(Read,offset,4,count);
                    const auto size=get32(count);
                    REQUIRE(size && size<=block && size<=length-offset);
                    memset(data,(offset/block)%251,size);
                    CC_SHA256_Update(&expected,data,size);
                    REQUIRE(fromParent(Read,offset,data,size));
                }
            }
        }
        checkHash();
        expectMessage(Done,length,0);
        REQUIRE(!active());
        const auto old=failures;
        REQUIRE(!channel.ServerFileContentsRequest(&channel,&req) && failures==old+1);
        receiveOffer(descriptor(@"網路診斷.log",length));
        expectMessage(Save,length,static_cast<uint32_t>(strlen(name)),data);
        REQUIRE(memcmp(data,name,strlen(name))==0);
        REQUIRE(fromParent(Save,length,nullptr,0));
        beginHash();
        uint32_t offset=0;
        while(offset<length){
            @autoreleasepool {
                const uint32_t n=std::min(block,length-offset);
                REQUIRE(pending.cbRequested==n && pending.nPositionLow==offset && pending.dwFlags==FILECONTENTS_RANGE);
                CLIPRDR_FILE_CONTENTS_RESPONSE r{};
                r.common.msgFlags=CB_RESPONSE_OK;
                r.common.dataLen=n+4;
                r.streamId=pending.streamId;
                r.cbRequested=n;
                memset(data,(offset/block)%251,n);r.requestedData=data;
                CC_SHA256_Update(&expected,data,n);
                REQUIRE(!channel.ServerFileContentsResponse(&channel,&r));
                REQUIRE(!channel.ServerFileContentsResponse(&channel,&r)); // retired reply, never written twice
                memset(data,0,n);
                expectMessage(Write,offset,n,data);
                CC_SHA256_Update(&actual,data,n);
                offset+=n;
                REQUIRE(fromParent(Write,offset,nullptr,0));
            }
        }
        checkHash();
        expectMessage(Done,length,0);
        REQUIRE(!active());
    }
}
int main(){
    @autoreleasepool {
        int fds[2]; REQUIRE(!socketpair(AF_UNIX,SOCK_STREAM,0,fds));
        parentFD=fds[0];
        REQUIRE(dup2(fds[1],12)==12);
        setenv("MYTERM_FILE_CHANNEL","12",1);
        int size=128*1024;
        REQUIRE(!setsockopt(12,SOL_SOCKET,SO_SNDBUF,&size,sizeof(size)));
        timeval timeout{2,0}; setsockopt(parentFD,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
        MyTermText engine;
        channel.ClientCapabilities=[](auto*,const CLIPRDR_CAPABILITIES* caps)->UINT{
            auto* c=reinterpret_cast<const CLIPRDR_GENERAL_CAPABILITY_SET*>(caps->capabilitySets);
            negotiated=(c->generalFlags&capabilities)==capabilities;
            return CHANNEL_RC_OK;
        };
        channel.ClientFormatList=[](auto*,const CLIPRDR_FORMAT_LIST* list)->UINT{
            if(list->numFormats) REQUIRE(list->numFormats==1 && list->formats[0].formatId==descriptorID &&
                !std::strcmp(list->formats[0].formatName,descriptorName));
            return CHANNEL_RC_OK;
        };
        channel.ClientFormatListResponse=[](auto*,auto*)->UINT{return CHANNEL_RC_OK;};
        channel.ClientFormatDataRequest=[](auto*,const CLIPRDR_FORMAT_DATA_REQUEST* req)->UINT{
            requestedFormat=req->requestedFormatId;return CHANNEL_RC_OK;
        };
        channel.ClientFormatDataResponse=[](auto*,const CLIPRDR_FORMAT_DATA_RESPONSE* r)->UINT{
            if(r->common.msgFlags==CB_RESPONSE_OK) { ++grants;REQUIRE(r->common.dataLen==596); }
            else REQUIRE(r->common.dataLen==0);
            return CHANNEL_RC_OK;
        };
        channel.ClientFileContentsRequest=[](auto*,const CLIPRDR_FILE_CONTENTS_REQUEST* r)->UINT{
            pending=*r;return CHANNEL_RC_OK;
        };
        channel.ClientFileContentsResponse=[](auto*,const CLIPRDR_FILE_CONTENTS_RESPONSE* r)->UINT{
            if(r->common.msgFlags==CB_RESPONSE_FAIL){ ++failures; REQUIRE(!r->cbRequested); return CHANNEL_RC_OK; }
            if(job.state==State::offered){ REQUIRE(r->cbRequested==8); return CHANNEL_RC_OK; }
            REQUIRE(job.state==State::reading && r->cbRequested<=65536 && r->streamId==901);
            sent+=r->cbRequested;
            CC_SHA256_Update(&actual,r->requestedData,r->cbRequested);
            return CHANNEL_RC_OK;
        };
        REQUIRE(engine.init(&channel));
        CLIPRDR_GENERAL_CAPABILITY_SET cap={CB_CAPSTYPE_GENERAL,12,CB_CAPS_VERSION_2,CB_USE_LONG_FORMAT_NAMES};
        CLIPRDR_CAPABILITIES c={{CB_TYPE_NONE,0,0},1,reinterpret_cast<CLIPRDR_CAPABILITY_SET*>(&cap)};
        REQUIRE(!channel.ServerCapabilities(&channel,&c) && !supported);
        cap.generalFlags=capabilities;
        REQUIRE(!channel.ServerCapabilities(&channel,&c) && supported);
        REQUIRE(!channel.MonitorReady(&channel,nullptr) && negotiated);
        acknowledge();
        CLIPRDR_FILE_CONTENTS_REQUEST early{};
        REQUIRE(!channel.ServerFileContentsRequest(&channel,&early) && failures==1);
        REQUIRE(!grants);
        for(uint32_t n:{0u,1u,32767u,32768u,32769u,65537u,limitBytes}) exercise(n);
        for(NSString* name in @[@"a/b.txt",@"a\\b.txt",@"a:b"]){
            receiveOffer(descriptor(name,2)); expectMessage(Fail,0,0);
            REQUIRE(!active());
        }
        REQUIRE(!descriptor(@"big",limitBytes+1));
        startJob(State::choosing);
        job.deadline=Clock::now();
        REQUIRE(!fromParent(Select,1,reinterpret_cast<const uint8_t*>("x"),1));
        end();expectMessage(Fail,0,0);
        startJob(State::choosing);offer();expectMessage(Cancel,0,0);
        startJob(State::choosing);cancel();expectMessage(Cancel,0,0);
        startJob(State::choosing);REQUIRE(engine.uninit(&channel));expectMessage(Cancel,0,0);
        REQUIRE(!active() && grants==7);
        // Simulate the gap between delivery of the last byte and the
        // parent's final clipboard acknowledgement. No AppKit window here.
        const auto id=++sequence;
        HUD::identity=id;
        HUD::sent(id-1,@"old.txt",1);
        REQUIRE(!HUD::awaitingCommit);
        HUD::sent(id,@"current.txt",100);
        REQUIRE(HUD::awaitingCommit && HUD::identity==id && HUD::total==100);
        HUD::finish(id-1,Done);
        REQUIRE(HUD::identity==id && !HUD::overlay);
        const auto token=HUD::generation;
        HUD::finish(id,Done);
        REQUIRE(!HUD::identity && !HUD::overlay && !HUD::awaitingCommit && !HUD::name);
        REQUIRE(HUD::generation!=token);
        HUD::identity=++sequence;
        HUD::sample(id,token);
        REQUIRE(HUD::identity==sequence && !HUD::overlay);
        HUD::finish(sequence,Cancel);
        REQUIRE(!HUD::identity && !HUD::overlay);
        printf("%zu CLIPRDR checks, 7 bidirectional sizes, 14 matching SHA-256 comparisons\n",checks);
    }
}
