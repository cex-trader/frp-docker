package main

import (
 "bytes"
 "encoding/binary"
 "fmt"
 "io"
 "log"
 "net"
 "net/http"
 "os"
 "strconv"
 "strings"
 "time"
)

func probe(args []string) error {
 payload := []byte("selfhosts-end-to-end-probe-20261128")
 mode, address := args[0], args[1]
 if mode=="socks-dns" { payload=[]byte{0x4a,0x43,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1} }
 if mode == "http" {
  request, err := http.NewRequest("GET", "http://"+address+"/", nil)
  if err != nil { return err }
  user, password, _ := strings.Cut(os.Getenv("FIXTURE_AUTH"), ":")
  request.SetBasicAuth(user,password)
  response, err := (&http.Client{Timeout:5*time.Second}).Do(request)
  if err != nil { return err }; defer response.Body.Close()
  body, err := io.ReadAll(response.Body)
  if err != nil { return err }
  if response.StatusCode != 200 || !bytes.Contains(bytes.ToLower(body),[]byte("<html")) { return fmt.Errorf("dashboard status=%d",response.StatusCode) }
  return nil
 }
 if mode == "tcp" || mode == "udp" {
  conn, err := net.DialTimeout(mode,address,5*time.Second)
  if err != nil { return err }; defer conn.Close(); conn.SetDeadline(time.Now().Add(5*time.Second))
  if _,err=conn.Write(payload);err!=nil{return err}
  buffer:=make([]byte,len(payload)); if _,err=io.ReadFull(conn,buffer);err!=nil{return err}
  if !bytes.Equal(buffer,payload){return fmt.Errorf("echo mismatch")};return nil
 }
 conn, err := net.DialTimeout("tcp",address,5*time.Second)
 if err != nil{return err};defer conn.Close();conn.SetDeadline(time.Now().Add(8*time.Second))
 if _,err=conn.Write([]byte{5,1,0});err!=nil{return err};greeting:=make([]byte,2)
 if _,err=io.ReadFull(conn,greeting);err!=nil{return err};if !bytes.Equal(greeting,[]byte{5,0}){return fmt.Errorf("SOCKS greeting mismatch")}
 host,portString,err:=net.SplitHostPort(args[2]);if err!=nil{return err};port,err:=strconv.Atoi(portString);if err!=nil{return err};ip:=net.ParseIP(host).To4();if ip==nil{return fmt.Errorf("fixture requires IPv4")}
 command:=byte(1);requestIP:=ip;requestPort:=port
 if mode=="socks-udp"||mode=="socks-dns"{command=3;requestIP=net.IPv4zero.To4();requestPort=0}
 request:=append([]byte{5,command,0,1},requestIP...);request=binary.BigEndian.AppendUint16(request,uint16(requestPort));if _,err=conn.Write(request);err!=nil{return err}
 header:=make([]byte,4);if _,err=io.ReadFull(conn,header);err!=nil{return err};if header[0]!=5||header[1]!=0{return fmt.Errorf("SOCKS command rejected: %v",header)}
 size:=4;if header[3]==4{size=16}else if header[3]==3{length:=make([]byte,1);if _,err=io.ReadFull(conn,length);err!=nil{return err};size=int(length[0])}
 bound:=make([]byte,size+2);if _,err=io.ReadFull(conn,bound);err!=nil{return err}
 if mode=="socks-tcp"{
  if _,err=conn.Write(payload);err!=nil{return err};buffer:=make([]byte,len(payload));if _,err=io.ReadFull(conn,buffer);err!=nil{return err};if !bytes.Equal(buffer,payload){return fmt.Errorf("SOCKS TCP echo mismatch")};return nil
 }
 relayHost,_,err:=net.SplitHostPort(address);if err!=nil{return err};relayPort:=binary.BigEndian.Uint16(bound[len(bound)-2:]);udp,err:=net.DialTimeout("udp",net.JoinHostPort(relayHost,strconv.Itoa(int(relayPort))),5*time.Second);if err!=nil{return err};defer udp.Close();udp.SetDeadline(time.Now().Add(5*time.Second))
 packet:=append([]byte{0,0,0,1},ip...);packet=binary.BigEndian.AppendUint16(packet,uint16(port));packet=append(packet,payload...);if _,err=udp.Write(packet);err!=nil{return err};buffer:=make([]byte,65535);n,err:=udp.Read(buffer);if err!=nil{return err}
 if mode=="socks-dns"{offset:=10;if n>4&&buffer[3]==4{offset=22}else if n>4&&buffer[3]==3{offset=7+int(buffer[4])};if n<offset+12||!bytes.Equal(buffer[offset:offset+2],payload[:2])||buffer[offset+2]&0x80==0||buffer[offset+3]&0xf!=0||binary.BigEndian.Uint16(buffer[offset+6:offset+8])==0{return fmt.Errorf("invalid SOCKS UDP DNS response")};return nil}
 if n<10||!bytes.HasSuffix(buffer[:n],payload){return fmt.Errorf("SOCKS UDP echo mismatch")};return nil
}

func main() {
 if len(os.Args)>2 { if err:=probe(os.Args[1:]);err!=nil{log.Fatal(err)};fmt.Println("probe passed");return }
 listener, err := net.Listen("tcp", ":18080")
 if err != nil { log.Fatal(err) }
 udp, err := net.ListenPacket("udp", ":18081")
 if err != nil { log.Fatal(err) }
 go func() {
  buf := make([]byte, 65535)
  for {
   n, peer, err := udp.ReadFrom(buf)
   if err != nil { return }
   if _, err := udp.WriteTo(buf[:n], peer); err != nil { log.Print(err) }
  }
 }()
 for {
  conn, err := listener.Accept()
  if err != nil { log.Fatal(err) }
  go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
 }
}
