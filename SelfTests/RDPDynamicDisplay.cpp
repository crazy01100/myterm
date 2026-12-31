// Pure scheduling and geometry regression. Use the locked, patched SDL3 source.
#include <cassert>
#include <climits>
#include <cstdio>
#include <vector>
#include "DynamicDisplay.hpp"
#include "Viewport.hpp"
#include "Hotspot.hpp"

using namespace myterm_display;
static constexpr Size base{1920,1080};
static constexpr Size small{960,600};
static constexpr Size wide{1120,700};
static void testPresentation() {
    using namespace fixedDesk;
    assert(!initialRect(0,0,0,900) && !initialRect(INT_MAX,0,500,640));
    // Usable work areas are already in points. Verify origins above/left of
    // the primary display and a nonzero left or top inset from the dock.
    for (const auto& work : std::vector<InitialRect>{{0,0,2048,1152},{-1920,24,1920,1056},
            {40,-982,1472,946},{-800,40,799,531},{0,0,400,290},{0,0,320,200}}) {
        const auto r=initialRect(work.x,work.y,work.w,work.h);
        assert(r && r->w<=work.w && r->h<=work.h);
        assert(std::abs(2*(r->x-work.x)+r->w-work.w)<=1);
        assert(std::abs(2*(r->y-work.y)+r->h-work.h)<=1);
        assert(r->w==std::min(work.w,std::max(360,int(std::round(work.w*.75)))));
        assert(r->h==std::min(work.h,std::max(220,int(std::round(work.h*.75)))));
    }
    for (int scale : {1,2}) for (const auto& p : {small,Size{1100,540},Size{2048,1152},Size{1512,949}}) {
        for (const auto& remote : {base,p}) {
            auto b=Viewport::fit(remote.w,remote.h,p.w*scale,p.h*scale,p.w,p.h);
            assert(b && b->matchesOutput(p.w*scale,p.h*scale));
            assert(!b->matchesOutput(p.w*scale,p.h*scale-1));
            auto next=Viewport::fit(remote.w,remote.h,p.w*scale,p.h*scale,p.w+1,p.h);
            assert(next && !b->sameGeometry(*next));
            const auto tip=cursorGeometry(*b,0,0,32,32);
            const auto center=cursorGeometry(*b,16,16,32,32);
            assert(tip && center && tip->x==0 && tip->y==0);
            assert(center->x==center->width/2 || center->x==(center->width-1)/2);
            assert(center->y==center->height/2 || center->y==(center->height-1)/2);
            assert(!(*tip==*center) && !cursorGeometry(*b,32,0,32,32));
        }
    }
}
static void testContinuousResize() {
    using fixedDesk::Viewport;
    fixedDesk::ResizeRetry retry;
    for (int scale : {1,2}) {
        Schedule flow;
        flow.frame(base);
        flow.caps(1,2560,1440,0);
        std::vector<Size> sent;
        auto send=[&](Size value) { sent.push_back(value); return true; };
        Size finalSize{};
        uint64_t now=1000;
        // One edge changes at a time, with alternating directions and an
        // output buffer still sized for the preceding frame.
        int oldW=960, oldH=600;
        for (int n=0;n<256;n++,now+=24) {
            const int delta=(n%32<16?n%32:31-n%32);
            const int w=963+delta*7, h=605+delta*3+(n%2);
            auto desired=Viewport::fit(1920,1080,w*scale,h*scale,w,h);
            assert(desired);
            auto preview=desired->preview(oldW*scale,oldH*scale);
            assert(preview && preview->matchesOutput(oldW*scale,oldH*scale));
            assert(preview->dx>=0 && preview->dy>=0);
            assert(preview->dx+preview->dw<=preview->pw && preview->dy+preview->dh<=preview->ph);
            assert(preview->dx<=1 || preview->dy<=1);
            assert(!desired->preview(0,h*scale));
            retry.defer(w*scale,h*scale,now);
            assert(retry.attempts==0 && retry.due==now+16);
            retry.defer(w*scale,h*scale,now+7);
            assert(retry.due==now+16);
            retry.dispatched();
            flow.poll({w,h},true,now,send);
            finalSize={w,h};
            oldW=w; oldH=h;
        }
        assert(sent.empty() && !flow.inFlight());
        for (int i=1;i<12;i++) {
            retry.defer(oldW*scale,oldH*scale,now);
            assert(retry.due>now);
            now=retry.due;
            retry.dispatched();
        }
        retry.defer(oldW*scale,oldH*scale,now);
        assert(!retry.due && retry.attempts==12);
        flow.poll(finalSize,true,now,send);
        assert(sent.empty());
        retry.clear();
        flow.poll(finalSize,false,now+300,send);
        assert(sent.size()==1 && sent.front()==fit(finalSize,budget));
        flow.frame(sent.front());
        assert(!flow.stopped && !flow.inFlight() && !retry.attempts);
        auto settled=Viewport::fit(sent.front().w,sent.front().h,oldW*scale,oldH*scale,oldW,oldH);
        assert(settled);
        const auto p=settled->remote(settled->local({sent.front().w-.5,sent.front().h-.5}));
        assert(p && p->x==sent.front().w-1 && p->y==sent.front().h-1);
    }
    puts("Continuous resize: 512 changing targets, bounded wait, final layout and bottom-right input passed");
}

int main() {
    testPresentation();
    testContinuousResize();
    assert(!fit({0,1000},budget).valid());
    assert(!fit({960,0},budget).valid());
    assert(!fit({200,200},39999).valid());
    assert(fit({961,600},budget)==small);
    assert(areaLimit(UINT_MAX,UINT_MAX,UINT_MAX)==budget);
    assert(areaLimit(2,400,300)==240000);
    assert(areaLimit(0,4096,2048)==0);
    assert(areaLimit(2,0,100)==0);
    assert(areaLimit(2,UINT_MAX,0)==0);
    assert((fit({3840,2160},budget)==Size{2560,1440}));
    size_t mapped=0;
    for(int w:{360,511,960,1440,1920,3024,3840,6016,8192,16384}) {
        for(int h:{220,320,600,900,1080,1440,1964,2160,3840,8192}) {
            for(uint64_t limit:{uint64_t(40000),uint64_t(1280*720),budget}) {
                const auto q=fit({w,h},limit);
                if(!q.valid())continue;
                assert(q.w>=200 && q.h>=200 && !(q.w&1));
                assert(q.w<=3840 && q.h<=2160 && uint64_t(q.w)*q.h<=limit);
                for(int ratio:{1,2}) {
                    if(w*ratio>16384||h*ratio>16384) continue;
                    auto box=fixedDesk::Viewport::fit(q.w,q.h,w*ratio,h*ratio,w,h);
                    assert(box);
                    for(int x:{0,q.w/2,q.w-1}) for(int y:{0,q.h/2,q.h-1}) {
                        auto p=box->remote(box->local({x+.5,y+.5}));
                        assert(p && p->x==x && p->y==y);
                        ++mapped;
                    }
                    assert(!box->remote({-1,-1}));
                    auto last=box->remote({-1,-1},true);
                    assert(last && last->x==0 && last->y==0);
                }
            }
        }
    }
    Schedule flow;
    std::vector<Size> sent;
    auto send=[&](Size q){sent.push_back(q);return true;};
    flow.frame(base);
    flow.poll(small,false,0,send);
    flow.poll(small,false,1000,send);
    assert(sent.empty()); // No DISP
    flow.caps(1,2560,1440,1000);
    flow.poll(small,false,1010,send);
    flow.poll(small,false,1499,send);
    assert(sent.empty());
    // A drag changes the target before the old layout's deadline.
    for(int n=0;n<20;n++)flow.poll({962+n,602+n},false,1500+n*10,send);
    flow.poll(wide,false,1700,send);
    flow.poll(wide,false,1999,send);
    flow.poll(wide,true,2000,send); // held input
    assert(sent.empty());
    flow.poll(wide,false,2050,send);
    assert(sent.size()==1 && sent.back()==wide && flow.inFlight());
    flow.poll(small,false,2600,send);
    assert(sent.size()==1 && flow.presented==base);
    flow.frame(wide);
    flow.poll(small,false,2900,send);
    assert(sent.size()==2 && sent.back()==small);
    flow.frame(small);
    for (int n=0;n<500;n++)flow.poll(small,false,3000+n*10,send);
    assert(sent.size()==2 && !flow.inFlight());
    flow.poll({},false,8900,send);
    flow.poll(wide,false,9000,send);
    flow.poll(wide,false,9300,send);
    assert(flow.inFlight());
    flow.poll(small,false,14300,send);
    assert(flow.stopped && !flow.inFlight() && flow.presented==small);
    flow.frame(wide); // late real pixels never authorize another request
    flow.caps(1,1920,1080,15000);
    flow.poll(small,false,17000,send);
    assert(sent.size()==3 && flow.stopped && flow.presented==wide);
    Schedule unsolicited;
    unsolicited.caps(1,2560,1440,0);
    unsolicited.frame(base);
    unsolicited.poll(small,false,0,send);
    unsolicited.poll(small,false,500,send);
    unsolicited.frame(small);
    unsolicited.frame(wide);
    for(int ms=600;ms<10000;ms+=20) unsolicited.poll(small,false,ms,send);
    assert(sent.size()==4 && !unsolicited.inFlight() && unsolicited.presented==wide);
    sent.clear();
    for(int reason=0;reason<5;reason++) {
        Schedule other;
        other.caps(1,2560,1440,0);
        other.frame(base);
        other.poll(small,false,0,send);
        other.poll(small,false,500,[&](Size){return reason!=0;});
        if(reason==1) other.frame(wide);
        if(reason==2) other.caps(1,200,200,800);
        if(reason==3) other.caps(1,0,1440,800);
        if(reason==4) other.stop();
        other.poll(wide,false,9999,send);
        assert(other.stopped && !other.inFlight() && sent.empty());
    }
    printf("Display scheduling passed, %zu geometry mappings verified\n",mapped);
}
