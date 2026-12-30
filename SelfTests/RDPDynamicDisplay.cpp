// Pure scheduling and geometry regression. Use the locked, patched SDL3 source.
#include <cassert>
#include <climits>
#include <cstdio>
#include <vector>
#include "DynamicDisplay.hpp"
#include "Viewport.hpp"

using namespace myterm_display;
static constexpr Size base{1920,1080};
static constexpr Size small{960,600};
static constexpr Size wide{1120,700};
int main() {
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
