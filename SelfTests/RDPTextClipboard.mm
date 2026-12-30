// Synthetic CLIPRDR peer. Run synchronously, with no NSApplication or event loop.
// No system clipboard access, real key events, credentials or network peers.
#import <AppKit/AppKit.h>
#include "MyTermText.hpp"
#include <freerdp/input.h>
#include <vector>
static int checks;
#define CHECK(test) do { ++checks; if (!(test)) { fprintf(stderr,"check failed at line %d\n",__LINE__); exit(1); } } while (0)
static std::vector<int> keys;
static bool inputEvent(rdpInput*, UINT16 flags, UINT8 key) {
    keys.push_back(flags == KBD_FLAGS_RELEASE ? -key : key);
    return true;
}
#define freerdp_input_send_keyboard_event inputEvent
#include "MyTermText.mm"
#undef freerdp_input_send_keyboard_event
static bool admit(uint8_t) { return true; }
static bool deny(uint8_t) { return false; }
static unsigned announcements, reads, writes, denied;
static NSString* expected = @"文字🙂";
static bool sendOnly(uint8_t operation) { return operation == toWindows; }
static bool receiveOnly(uint8_t operation) { return operation == toMac; }

static void exercise() {
    NSPasteboard* board = [NSPasteboard pasteboardWithUniqueName];
    CHECK(board != nil);
    NSString* text = @"繁體中文 注音 🔧\n$hello = 'test'\n  ";
    for (NSString* value in @[text, @" ", @"a\nb", @"\t", @"https://example.invalid/", @"🙂"]) {
        CHECK([decode(encode(value)) isEqual:value]);
    }
    CHECK([decode(encode(@"A\rB\r\nC")) isEqual:@"A\nB\nC"]);
    CHECK(!encode(@"") && !encode(@"a\0b"));
    NSString* max = [@"a" stringByPaddingToLength:limit/2-1 withString:@"x" startingAtIndex:0];
    CHECK(encode(max).length == limit);
    CHECK(!encode([max stringByAppendingString:@"x"]));
    CHECK(!encode([max stringByAppendingString:@"\n"]));
    const uint8_t invalid[] = { 'x',0,0,0,1,0,0,0 };
    CHECK(!decode([NSData dataWithBytes:invalid length:8]));
    CHECK(!decode([NSData dataWithBytes:invalid length:3]));
    CHECK(!decode([NSData dataWithBytes:invalid+2 length:4]));
    const uint8_t surrogate[] = { 0,0xd8,0,0 };
    CHECK(!decode([NSData dataWithBytes:surrogate length:4]));
    CHECK(!decode([NSMutableData dataWithLength:limit+2]));
    for (NSString* type in @[owner, @"com.apple.pasteboard.promised-file-url", @"com.apple.filepromise",
          NSPasteboardTypeURL, NSPasteboardTypeFileURL, NSPasteboardTypePNG, NSPasteboardTypeTIFF]) {
        NSPasteboardItem* item = [NSPasteboardItem new];
        CHECK([item setString:@"synthetic" forType:NSPasteboardTypeString]);
        CHECK([item setString:@"test" forType:type]);
        [board clearContents];
        CHECK([board writeObjects:@[item]] && !plain(board));
    }
    [board clearContents];
    CHECK([board setString:@"sentinel" forType:NSPasteboardTypeString] && plain(board));
    NSInteger version = board.changeCount;
    CHECK(!commit(board,text,version-1));
    CHECK([[board stringForType:NSPasteboardTypeString] isEqual:@"sentinel"]);

    rdpSettings* settings = freerdp_settings_new(0);
    CHECK(settings);
    CHECK(freerdp_settings_set_bool(settings,FreeRDP_RedirectClipboard,FALSE));
    CHECK(!MyTermText::configure(settings));
    CHECK(!MyTermText::permittedConfiguration(settings));
    CHECK(freerdp_settings_set_bool(settings,FreeRDP_RedirectClipboard,TRUE));
    CHECK(MyTermText::configure(settings));
    UINT32 mask = freerdp_settings_get_uint32(settings,FreeRDP_ClipboardFeatureMask);
    CHECK(mask == (CLIPRDR_FLAG_LOCAL_TO_REMOTE | CLIPRDR_FLAG_REMOTE_TO_LOCAL));
    CHECK(!(mask & (CLIPRDR_FLAG_LOCAL_TO_REMOTE_FILES|CLIPRDR_FLAG_REMOTE_TO_LOCAL_FILES)));
    for (UINT32 invalidMask : {0u, 1u, 16u, mask|CLIPRDR_FLAG_LOCAL_TO_REMOTE_FILES,
                               mask|CLIPRDR_FLAG_REMOTE_TO_LOCAL_FILES, 0xffffffffu}) {
        CHECK(freerdp_settings_set_uint32(settings,FreeRDP_ClipboardFeatureMask,invalidMask));
        CHECK(!MyTermText::permittedConfiguration(settings));
    }
    freerdp_settings_free(settings);
    MyTermText engine;
    rdpContext session{};
    rdpInput input{};
    session.input = &input;
    CliprdrClientContext channel{};
    channel.rdpcontext = &session;
    channel.ClientCapabilities = [](auto*,const CLIPRDR_CAPABILITIES* caps) -> UINT {
        CHECK(caps->cCapabilitiesSets == 1);
        const auto* base = reinterpret_cast<const CLIPRDR_GENERAL_CAPABILITY_SET*>(caps->capabilitySets);
        CHECK(base->generalFlags == CB_USE_LONG_FORMAT_NAMES);
        return 0;
    };
    channel.ClientFormatList = [](auto*, const CLIPRDR_FORMAT_LIST* list) -> UINT {
        CHECK(announcements++ == 0 ? !list->numFormats :
             list->numFormats==1 && list->formats[0].formatId==13 && !list->formats[0].formatName);
        return 0;
    };
    channel.ClientFormatListResponse = [](auto*,const CLIPRDR_FORMAT_LIST_RESPONSE* reply) -> UINT {
        CHECK(reply->common.msgFlags==CB_RESPONSE_OK); return 0;
    };
    channel.ClientFormatDataRequest = [](auto*,const CLIPRDR_FORMAT_DATA_REQUEST* req) -> UINT {
        ++reads; CHECK(req->requestedFormatId==13); return 0;
    };
    channel.ClientFormatDataResponse = [](auto*,const CLIPRDR_FORMAT_DATA_RESPONSE* reply) -> UINT {
        if (reply->common.msgFlags == CB_RESPONSE_OK) {
            ++writes;
            CHECK([decode([NSData dataWithBytes:reply->requestedFormatData length:reply->common.dataLen]) isEqual:expected]);
        } else {
            CHECK(!reply->common.dataLen && !reply->requestedFormatData);
            ++denied;
        }
        return 0;
    };
    CHECK(!engine.init(nullptr));
    CHECK(engine.init(&channel));
    CHECK(!channel.ServerFileContentsRequest && !channel.ServerFileContentsResponse);
    CHECK(channel.MonitorReady(&channel,nullptr)==0);
    auto ack = [&](){
        CLIPRDR_FORMAT_LIST_RESPONSE reply{};
        reply.common.msgFlags = CB_RESPONSE_OK;
        CHECK(!channel.ServerFormatListResponse(&channel,&reply));
        pump(board,admit);
    };
    auto request = [&](UINT32 id) {
        CLIPRDR_FORMAT_DATA_REQUEST req{};
        req.requestedFormatId = id;
        CHECK(!channel.ServerFormatDataRequest(&channel,&req));
    };
    auto announce = [&](UINT32 id) {
        CLIPRDR_FORMAT format{};
        format.formatId = id;
        CLIPRDR_FORMAT_LIST list{};
        list.numFormats = 1; list.formats = &format;
        CHECK(!channel.ServerFormatList(&channel,&list));
        pump(board,admit);
    };
    auto answer = [&]() {
        NSData* data = encode(text);
        CLIPRDR_FORMAT_DATA_RESPONSE reply{};
        reply.common.msgFlags = CB_RESPONSE_OK;
        reply.common.dataLen = static_cast<UINT32>(data.length);
        reply.requestedFormatData = static_cast<const BYTE*>(data.bytes);
        CHECK(!channel.ServerFormatDataResponse(&channel,&reply));
        pump(board,admit);
    };
    ack();
    request(13); answer();
    CHECK(denied == 1 && !writes && version == board.changeCount);
    CHECK(!startCommand(Command::paste,board,receiveOnly));
    CHECK(!startCommand(Command::copy,board,sendOnly));
    CHECK(!startCommand(Command::existing,board,deny));
    CHECK(begin(Command::paste,version,encode(@"文字🙂")));
    CHECK(keys.empty()); ack();
    CHECK(keys == std::vector<int>({29,47,-47,-29}));
    request(15); request(13); pump(board,admit); request(13);
    CHECK(writes==1 && denied==3 && task.id==0);
    for (int i=0;i<4;++i) {
        CHECK(begin(Command::paste,board.changeCount,encode(@"文字🙂")));
        ack();
        if (!i) MyTermText::cancel();
        if (i==1) task.until = Clock::now();
        if (i==2) [board clearContents];
        request(13); pump(board, i==3 ? deny : admit);
        CHECK(writes==1 && !task.id);
    }
    // Exercise the same command entry used by the menu, not just the encoder.
    // No content leaves the fixture and only the Unicode payload is offered.
    auto paste = [&](NSString* value, NSArray<NSString*>* markers) {
        NSPasteboardItem* item = [NSPasteboardItem new];
        CHECK([item setString:value forType:NSPasteboardTypeString]);
        for (NSString* type in markers) CHECK([item setString:@"synthetic-marker" forType:type]);
        [board clearContents];
        CHECK([board writeObjects:@[item]]);
        const NSInteger stamp = board.changeCount;
        const auto before = writes, beforeOffers = announcements;
        CHECK(plain(board));
        CHECK(!startCommand(Command::paste,board,deny));
        CHECK(writes==before && announcements==beforeOffers && !task.id);
        expected = normalized(value);
        keys.clear();
        CHECK(startCommand(Command::paste,board,sendOnly));
        CHECK(keys.empty() && announcements == beforeOffers+1 && writes==before);
        NSMutableData* queued = task.outgoing;
        CHECK(queued.length == 2 * (1+[expected stringByReplacingOccurrencesOfString:@"\n" withString:@"\r\n"].length));
        CHECK(!startCommand(Command::paste,board,sendOnly));
        ack();
        CHECK(keys==std::vector<int>({29,47,-47,-29}));
        request(13); pump(board,sendOnly);
        CHECK(writes==before+1 && !task.id && stamp==board.changeCount);
        CHECK([queued isEqualToData:[NSMutableData dataWithLength:queued.length]]);
        request(13); pump(board,sendOnly);
        CHECK(writes==before+1 && board.changeCount==stamp);
    };
    paste(text,@[]);
    paste(@"one\r\ntwo\r三\n\nfour\n",@[]);
    paste([@"z" stringByPaddingToLength:2048 withString:@"z" startingAtIndex:0],@[]);
    paste(max,@[]);
    paste(@"  synthetic pass 🔑  ",@[@"tw.local.MySSHClient.credential-owner"]);
    paste(@"synthetic-manager",@[@"org.nspasteboard.ConcealedType"]);
    paste(@"synthetic-typed",@[@"org.nspasteboard.TransientType",@"org.nspasteboard.AutoGeneratedType"]);
    // Credential paste must also fail closed after the command starts.
    const auto delivered = writes;
    CHECK(startCommand(Command::paste,board,sendOnly));
    NSMutableData* abandoned = task.outgoing;
    ack(); MyTermText::cancel(); request(13); pump(board,admit);
    CHECK(writes==delivered && !task.id);
    CHECK([abandoned isEqualToData:[NSMutableData dataWithLength:abandoned.length]]);
    CHECK(startCommand(Command::paste,board,sendOnly));
    ack(); request(13); pump(board,deny);
    CHECK(!task.id && writes==delivered);
    CHECK(startCommand(Command::paste,board,sendOnly));
    ack(); [board clearContents]; request(13); pump(board,admit);
    CHECK(!task.id && writes==delivered);
    version = board.changeCount;
    announce(15);
    CHECK(!begin(Command::existing,version,nil));
    announce(13);
    CHECK(!reads && board.changeCount == version);
    CHECK(startCommand(Command::copy,board,receiveOnly));
    task.until = Clock::now();
    announce(13);
    CHECK(!reads && !task.id && board.changeCount == version);
    keys.clear();
    CHECK(startCommand(Command::copy,board,receiveOnly));
    CHECK(keys==std::vector<int>({29,46,-46,-29}) && !reads);
    announce(13); CHECK(reads == 1);
    answer();
    CHECK([[board stringForType:NSPasteboardTypeString] isEqual:text] && !plain(board));
    CHECK(begin(Command::existing,board.changeCount,nil));
    [board clearContents];
    CHECK([board setString:@"new" forType:NSPasteboardTypeString]);
    version=board.changeCount;
    answer();
    CHECK(version == board.changeCount && [[board stringForType:NSPasteboardTypeString] isEqual:@"new"]);
    CHECK(begin(Command::existing,version,nil));
    MyTermText::cancel();
    CHECK(!begin(Command::existing,version,nil));
    answer(); CHECK(version==board.changeCount);
    CHECK(begin(Command::existing,version,nil));
    announce(13); answer(); CHECK(version==board.changeCount);
    CHECK(begin(Command::existing,version,nil));
    task.until = Clock::now();
    answer(); CHECK(version==board.changeCount);
    CHECK(begin(Command::existing,version,nil));
    CHECK(engine.uninit(&channel));
    answer(); CHECK(version==board.changeCount && !task.id);
    CHECK(writes==8 && denied==17);
    [board releaseGlobally];
}
int main() {
    @autoreleasepool { exercise(); }
    printf("%d native text assertions passed, private pasteboard only\n",checks);
}
