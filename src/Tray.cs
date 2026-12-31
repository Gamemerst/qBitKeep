namespace PortSyncDesktop {
    using System;
    using System.IO;
    using System.Xml;
    using System.Runtime.InteropServices;
    using System.Collections.Generic;
    using System.Text.RegularExpressions;

    // Only the app's constant XAML is tokenized. All choices are assigned as
    // typed brushes or colors afterwards, never parsed as markup or URIs.
    public sealed class Palette {
        readonly int accent, paper, logo, ok, problem;
        public readonly Dictionary<string,string> Paints=new Dictionary<string,string>();
        public Palette(string[] rgb) {
            if (rgb==null || rgb.Length!=9) throw new ArgumentException("Palette");
            foreach(string color in rgb)
                if (color==null || !Regex.IsMatch(color,@"\A[0-9A-F]{6}\z")) throw new ArgumentException("RGB");
            accent=Number(rgb[0]); paper=Limit(Number(rgb[1]),.024);
            logo=Number(rgb[2]); ok=Number(rgb[3]); problem=Number(rgb[4]);
        }
        static int Number(string raw) { return Convert.ToInt32(raw,16); }
        static int Mix(int a,int b,double fraction) {
            double f=Math.Min(1,Math.Max(0,fraction));
            int c=0;
            for (int s=0;s<=16;s+=8) c|=(int)Math.Round(((a>>s)&255)*(1-f)+((b>>s)&255)*f)<<s;
            return c;
        }
        static double Linear(int value) {
            double x=(value&255)/255.0;
            return x<=.04045?x/12.92:Math.Pow((x+.055)/1.055,2.4);
        }
        static double Light(int c) { return .2126*Linear(c>>16)+.7152*Linear(c>>8)+.0722*Linear(c); }
        static int Limit(int c,double maximum) {
            while(Light(c)>maximum) c=Mix(c,0,.05);
            return c;
        }
        static int Bright(int c,double minimum) {
            while(Light(c)<minimum) c=Mix(c,0xffffff,.08);
            return c;
        }
        public static bool Dark(int rgb) { return Light(rgb)<.20; }
        public static int Glow(int rgb,int step) {
            return step==1 || step==2 ? Mix(rgb,Light(rgb)>.74?0x777777:0xffffff,step*.18) : rgb;
        }
        // Tone the original dark surfaces with the new hue. Preserve semantic
        // warnings, third-party logos and the full original Proton palette.
        int Tint(int c,bool emblem) {
            if (emblem) {
                if (logo==0x946aff) return c;
                if (c==0x946aff) return logo;
                if (c==0x5833db || c==0x613bff) return Mix(logo,0,.36);
                if (c==0x9169ff || c==0x7165ff) return Mix(logo,0,.13);
                return Mix(logo,0xffffff,c==0x43cbe9?.23:c==0xbea7ff?.42:.64);
            }
            if (c==0x55f2bf) return ok==c?c:Bright(ok,.48);
            if (logo!=0x946aff && (c==0x68ebc4 || c==0x79eccd || c==0xc6adff || c==0xbaabff || c==0xbfaff8))
                return Bright(logo,.55);
            if (c==0xff859f) return problem==c?c:Bright(problem,.44);
            if (accent==0x8362ff && paper==0x141126) return c;
            if (c==0x141126) return paper;
            if (c==0x8362ff || c==0x6945f5 || c==0x7654f7 || c==0x6846c6) {
                int fill=Bright(accent,.14);
                return Limit(fill,c==0x8362ff?.174:.119);
            }
            int r=c>>16,g=(c>>8)&255,b=c&255;
            if (b<=r || b<=g || c==0x5095f6 || c==0x987bff || c==0xc5abff || c==0x5333cb) return c;
            if (c==0x483778 || c==0x3b3061) return Limit(Mix(paper,accent,.31),.08);
            // Secondary labels are close to neutral even with a vivid preset.
            if (r>=151 && b-r<67 && b-g<71) {
                int gray=Math.Min(250,Math.Max(181,(r+g+b)/3));
                return Mix(gray*0x010101,Bright(accent,.55),.16);
            }
            if (c==0x463c6b || c==0x483f66 || c==0x413763) return Mix(paper,0xa5b4ca,.30);
            int top=Math.Max(g,r);
            double intensity=(top+b)/2.0;
            if (intensity<84) return Limit(Mix(paper,Limit(Bright(accent,.14),.42),Math.Max(0,(intensity-28)/235.0)),.052);
            if (intensity<145) return Mix(paper,Limit(Bright(accent,.22),.45),Math.Min(.65,intensity/210));
            if (intensity>=241) return c;
            int light=Bright(accent,.43);
            return Mix(light,0xffffff,(intensity-159)/111);
        }
        public string Ink(string hex,bool emblem) {
            string raw=hex.TrimStart('#');
            int n=raw.Length-6;
            return "#"+raw.Substring(0,n)+Tint(Number(raw.Substring(n)),emblem).ToString("X6");
        }
        static XmlDocument Template(string markup) {
            var document=new XmlDocument { PreserveWhitespace=true, XmlResolver=null };
            var settings=new XmlReaderSettings { DtdProcessing=DtdProcessing.Prohibit, XmlResolver=null };
            using(var input=new StringReader(markup))
            using(var reader=XmlReader.Create(input,settings)) document.Load(reader);
            return document;
        }
        static readonly HashSet<string> PaintAttributes=new HashSet<string> {
            "Background","Foreground","CaretBrush","BorderBrush","Stroke","Fill","Color","Value"
        };
        public static string Bind(string markup) {
            var document=Template(markup);
            bool styles=false;
            foreach(XmlElement element in document.SelectNodes("//*")) {
                if(element.LocalName=="Style") styles=true;
                if(element.SelectSingleNode("ancestor-or-self::*[local-name()='Window.Icon']")!=null) continue;
                foreach(XmlAttribute attr in element.Attributes) {
                    string value=attr.Value;
                    foreach(string id in new string[]{"Primary","Surface","Rim","Lilac"})
                        if(value=="{StaticResource "+id+"}") attr.Value="{DynamicResource Live"+id+"}";
                    if(!PaintAttributes.Contains(attr.Name) || (attr.Name=="Color" && !styles)) continue;
                    if(!Regex.IsMatch(value,@"\A#(?:[A-Fa-f0-9]{6}|[A-Fa-f0-9]{8})\z")) continue;
                    string prefix=attr.Name=="Color"?"Tone":"Ink";
                    attr.Value="{DynamicResource "+prefix+value.Substring(1)+"}";
                }
            }
            return document.OuterXml;
        }
        public void Define(string boundMarkup) {
            foreach(XmlAttribute attr in Template(boundMarkup).SelectNodes("//@*")) {
                Match m=Regex.Match(attr.Value,@"\A\{DynamicResource ((?:Ink|Tone)([0-9A-Fa-f]{6,8}))\}\z");
                if(m.Success) Paints[m.Groups[1].Value]=Ink(m.Groups[2].Value,false);
            }
        }
        // Return the physical work area in DIPs. Adapt to very narrow and
        // short desktops only after ordinary vertical scrolling is exhausted.
        public static double Fit(double width,double height,double design,double minimum) {
            if (width<=0 || height<=0 || design<=0 || minimum<=0) return 1;
            return Math.Min(1,Math.Min(Math.Max(1,width-32)/design,Math.Max(1,height-32)/minimum));
        }
    }

    // Display hints only. Never use an illustration to choose or trust a tunnel.
    // Only fixed resource identifiers and generated RGB values can reach WPF.
    public static class VpnMark {
        static readonly Regex separators=new Regex(@"[^\p{L}\p{Nd}]+");
        static readonly Dictionary<string,string> names=new Dictionary<string,string> {
            {"PROTONVPN","Proton"}, {"AIRVPN","Air"}, {"EDDIE","Air"},
            {"PIA","Pia"}, {"PIAVPN","Pia"}, {"PRIVATEINTERNETACCESS","Pia"},
            {"MULLVAD","Mullvad"}, {"MULLVADVPN","Mullvad"},
            {"WINDSCRIBE","Windscribe"}, {"WINDSCRIBEVPN","Windscribe"},
            {"IVPN","Ivpn"}, {"NORDVPN","Nord"}, {"NORDLYNX","Nord"},
            {"SURFSHARK","Surfshark"}, {"SURFSHARKVPN","Surfshark"},
            {"EXPRESSVPN","Express"}, {"CYBERGHOST","Ghost"}, {"CYBERGHOSTVPN","Ghost"},
            {"TORGUARD","TorGuard"}, {"HIDEME","HideMe"}, {"PRIVATEVPN","Private"},
            {"PUREVPN","Pure"}, {"AZIREVPN","Azire"}, {"OVPN","Ovpn"}
        };
        public static string ForAdapter(string name) {
            if (String.IsNullOrWhiteSpace(name) || name.Length>128) return "Tunnel";
            string upper=name.Trim().ToUpperInvariant();
            string words=" "+separators.Replace(upper," ")+" ";
            words=words.Replace(" PRIVATE INTERNET ACCESS "," PIA ").Replace(" HIDE ME "," HIDEME ")
                       .Replace(" CYBER GHOST "," CYBERGHOST ").Replace(" WIRE GUARD "," WIREGUARD ")
                       .Replace(" OPEN VPN "," OPENVPN ");
            string[] tokens=words.Split(new char[]{' '},StringSplitOptions.RemoveEmptyEntries);
            string protocol=null;
            for (int i=0;i<tokens.Length;i++) {
                string key=tokens[i], id;
                if (names.TryGetValue(key,out id)) return id;
                if (i+1<tokens.Length && tokens[i+1]=="VPN" && names.TryGetValue(key+"VPN",out id)) return id;
                if (key=="WIREGUARD") protocol="WireGuard";
                if (key=="OPENVPN") protocol="OpenVPN";
            }
            // Only a standalone protocol gets its own symbol. Keep custom tunnel
            // names distinct even if several use the same protocol or driver.
            if (protocol!=null && tokens.Length==1) return protocol;

            // Deterministic local artwork for renamed or unrecognized providers.
            // No custom names enter XAML, URLs, files or an unbounded icon cache.
            uint seed=2166136261u;
            foreach (char c in upper) seed=unchecked((seed^c)*16777619u);
            int rgb=0;
            for (int n=0;n<3;n++) rgb=(rgb<<8) | (120+(int)((seed>>(8*n))&127));
            return "Custom"+((seed>>24)&7).ToString()+"#"+rgb.ToString("X6");
        }
    }


    public static class Native {
        [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
        [DllImport("user32.dll")] static extern uint GetDpiForSystem();
        [DllImport("user32.dll")] static extern int GetSystemMetricsForDpi(int index, uint dpi);
        [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr handle, out Rect rect);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr handle, IntPtr order, int x, int y, int w, int h, uint flags);
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr handle, int key, ref int value, int size);
        [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }

        public static IntPtr BeginDpi() {
            try {
                IntPtr old = SetThreadDpiAwarenessContext(new IntPtr(-4));
                return old != IntPtr.Zero ? old : SetThreadDpiAwarenessContext(new IntPtr(-3));
            } catch (EntryPointNotFoundException) { return IntPtr.Zero; }
        }
        public static void RestoreDpi(IntPtr old) {
            if (old != IntPtr.Zero) SetThreadDpiAwarenessContext(old);
        }
        public static int IconSize() {
            int size;
            try { size = GetSystemMetricsForDpi(49, GetDpiForSystem()); }
            catch (EntryPointNotFoundException) { size = GetSystemMetrics(49); }
            return Math.Max(16, Math.Min(128, size));
        }
        // Work area and window bounds are physical desktop coordinates, including
        // negative origins for displays to the left of the main screen.
        public static int Clamp(int at, int min, int max, int length) {
            return Math.Max(min, Math.Min(at, max - length));
        }
        public static void Place(IntPtr hwnd, bool compact, int x, int y, int l, int t, int r, int b, int gap) {
            Rect window;
            if (!GetWindowRect(hwnd, out window)) return;
            int w = window.Right-window.Left, h = window.Bottom-window.Top;
            int px = compact ? x-w+gap*2 : l+(r-l-w)/2;
            int py = compact ? (y-h-gap<t ? y+gap : y-h-gap) : t+(b-t-h)/2;
            SetWindowPos(hwnd, IntPtr.Zero, Clamp(px,l+gap,r-gap,w), Clamp(py,t+gap,b-gap,h),0,0,0x15);
            int dark = 1, rounded = 2, border = 0x00784452;
            try {
                DwmSetWindowAttribute(hwnd,20,ref dark,4);
                DwmSetWindowAttribute(hwnd,33,ref rounded,4);
                DwmSetWindowAttribute(hwnd,34,ref border,4);
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        public static void KeepVisible(IntPtr hwnd,int l,int t,int r,int b) {
            Rect frame;
            if (!GetWindowRect(hwnd,out frame)) return;
            int x=Clamp(frame.Left,l,r,frame.Right-frame.Left), y=Clamp(frame.Top,t,b,frame.Bottom-frame.Top);
            if (x!=frame.Left || y!=frame.Top) SetWindowPos(hwnd,IntPtr.Zero,x,y,0,0,0x15);
        }
        // Grid-aligned paths in 16-unit coordinates. A thin dark keyline
        // gives the same silhouette on both light and dark taskbars.
        static bool Shield(double x, double y, double inset) {
            // Vertical shoulders flow into the same quadratic base as the
            // in-window shield. Offset along its normal for an even rim.
            double t=Math.Max(0,(y-9.2)/6.2);
            double slope=14*t/6.2;
            return y >= .7+.36*x+1.06*inset &&
                   x <= 7*(1-t*t)-inset*Math.Sqrt(1+slope*slope);
        }
        static bool Triangle(double x, double y, double inset) {
            return y >= .66+inset && y <= 15.5-inset && x <= 7.65-inset &&
                   x <= .46+.525*y-1.13*inset;
        }
        public static byte[] Artwork(bool good, int size) {
            return Artwork(good,size,0);
        }
        public static byte[] Artwork(bool good, int size, int glow) {
            return Artwork(good,size,glow,-1);
        }
        public static byte[] Artwork(bool good, int size, int glow,int custom) {
            if (size<16 || size>128) throw new ArgumentOutOfRangeException("size");
            if (glow<0 || glow>4) throw new ArgumentOutOfRangeException("glow");
            int maskStride = ((size+31)/32)*4;
            int pixels = size*size*4;
            byte[] mask = new byte[maskStride*size];
            // The silhouette stays fixed throughout a warning pulse.
            int red = good ? 65 : 255, green = good ? 234 : 86+glow*27, blue = good ? 184 : 108+glow*20;
            if (glow==3) { red=174; green=152; blue=255; }
            if (glow==4) { red=161; green=184; blue=232; }
            if (custom>0xffffff || custom< -1) throw new ArgumentOutOfRangeException("custom");
            bool pale=custom>=0 && Palette.Dark(custom);
            if (custom>=0) {
                int rgb=Palette.Glow(custom,glow);
                red=rgb>>16; green=(rgb>>8)&255; blue=rgb&255;
            }
            double rim = size<=20 ? 1.5 : 1.35;
            double edge = Math.Min(.48, 9.0/size);
            using (var buffer = new MemoryStream()) using (var bin = new BinaryWriter(buffer)) {
                bin.Write(new byte[]{0,0,1,0,1,0,(byte)size,(byte)size,0,0,1,0,32,0});
                foreach (int field in new int[]{40+pixels+mask.Length,22,40,size,size*2,0x00200001,0,pixels,0,0,0,0}) bin.Write(field);
                // Direct 8x8 coverage at the requested size. No rescaled bitmaps.
                for (int row=0; row<size; row++) for (int col=0; col<size; col++) {
                    int inside=0, color=0;
                    for (int j=0;j<8;j++) for(int i=0;i<8;i++) {
                        double x=(col+(i+.5)/8)*16/size, y=(size-1-row+(j+.5)/8)*16/size;
                        double dx=Math.Abs(x-8);
                        if (glow==4) {
                            // A quiet clock for startup and a closed client.
                            double r=dx*dx+(y-8)*(y-8);
                            if (r>(7+edge)*(7+edge)) continue;
                            if ((r<=49 && r>=(7-rim)*(7-rim)) || (dx<.8 && y>4 && y<=8.7) ||
                                (x>=8 && x<11.5 && Math.Abs(y-8-.48*(x-8))<.87)) color++;
                        } else if (glow==3) {
                            if (!Shield(dx,y,-edge)) continue;
                            if ((dx>=1 && dx<=3 && y>=5 && y<=11) || (Shield(dx,y,0) && !Shield(dx,y,rim))) color++;
                        } else if (good) {
                            if (!Shield(dx,y,-edge)) continue;
                            // The two flat-ended strokes meet in a mitred corner.
                            bool check = Math.Abs(y-10.45+Math.Abs(x-7))<1.38 &&
                                         x+y>12.45 && x-y<6.25;
                            if (check || (Shield(dx,y,0) && !Shield(dx,y,rim))) color++;
                        } else {
                            if (!Triangle(dx,y,-edge)) continue;
                            bool mark = dx<1 && ((y>=6 && y<10) || (y>=11 && y<13));
                            if (mark || (Triangle(dx,y,0) && !Triangle(dx,y,rim))) color++;
                        }
                        inside++;
                    }
                    if (inside==0) {
                        mask[maskStride*row+col/8] |= (byte)(128>>(col%8));
                        bin.Write(0);
                    } else {
                        int ink=inside-color;
                        bin.Write((byte)((color*blue+ink*(pale?248:37))/inside));
                        bin.Write((byte)((color*green+ink*(pale?248:19))/inside));
                        bin.Write((byte)((color*red+ink*(pale?248:16))/inside));
                        bin.Write((byte)((inside*255+32)/64));
                    }
                }
                bin.Write(mask);
                bin.Flush();
                return buffer.ToArray();
            }
        }
    }
}
