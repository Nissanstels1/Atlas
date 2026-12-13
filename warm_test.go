package dns
import (
 "testing"
 "context"
 "time"
 "net"
 "sync/atomic"
 "github.com/miekg/dns"
 "github.com/sagernet/sing-box/adapter"
)
type hotTransport struct {
 adapter.DNSTransport
 calls atomic.Int32
 tag string
}
func (h *hotTransport) Type() string{return "https"}
func (h *hotTransport) Tag() string{return h.tag}
func (h *hotTransport) Exchange(ctx context.Context,m *dns.Msg)(*dns.Msg,error){
 h.calls.Add(1)
 r:=new(dns.Msg);r.SetReply(m)
 r.Answer=[]dns.RR{&dns.A{Hdr:dns.RR_Header{Name:"hot.example.",Rrtype:dns.TypeA,Class:dns.ClassINET,Ttl:60},A:net.IPv4(1,2,3,4)}}
 return r,nil
}
func TestAtlasWarm(t *testing.T){
 c:=NewClient(ClientOptions{Context:context.Background(),IndependentCache:true})
 m:=new(dns.Msg);m.SetQuestion("hot.example.",dns.TypeA)
 q:=m.Question[0]
 for _,tag:=range []string{"fakeip","direct-doh","secure"}{
 h:=&hotTransport{tag:tag}
 r,_:=h.Exchange(context.Background(),m)
 h.calls.Store(0)
 c.storeCache(h,q,r,5)
 for i:=0;i<20;i++{c.loadResponse(q,h,true)}
 time.Sleep(250*time.Millisecond)
 _,ttl:=c.loadResponse(q,h,false)
 if tag=="direct-doh" {if ttl<50 || h.calls.Load()!=1 {t.Errorf("%s ttl=%d requests=%d",tag,ttl,h.calls.Load())}} else if h.calls.Load()!=0{t.Errorf("%s should not refresh",tag)}
 }
}
