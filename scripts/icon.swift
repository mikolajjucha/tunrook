import AppKit

// Reproducible vector artwork, full-size and optically simplified at small sizes.
let folder = URL(fileURLWithPath:CommandLine.arguments[1])
func color(_ hex:Int) -> NSColor {
    NSColor(srgbRed:CGFloat(hex>>16)/255, green:CGFloat((hex>>8)&255)/255, blue:CGFloat(hex&255)/255, alpha:1)
}
func shape(_ points:[(CGFloat,CGFloat)]) -> NSBezierPath {
    let path=NSBezierPath()
    for (i,p) in points.enumerated() {
        let v=NSPoint(x:p.0,y:p.1)
        if i==0 {path.move(to:v)} else {path.line(to:v)}
    }
    path.close()
    return path
}
func render(_ pixels:Int)->Data {
    let bitmap=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:pixels,pixelsHigh:pixels,bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
    let ctx=NSGraphicsContext(bitmapImageRep:bitmap)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current=ctx
    let scale=CGFloat(pixels)/1024
    ctx.cgContext.scaleBy(x:scale,y:scale)
    let base=NSBezierPath(roundedRect:NSRect(x:100,y:100,width:824,height:824),xRadius:192,yRadius:192)
    NSGraphicsContext.saveGraphicsState()
    let shadow=NSShadow()
    shadow.shadowOffset=NSSize(width:0,height:-14*scale)
    shadow.shadowBlurRadius=24*scale
    shadow.shadowColor=NSColor.black.withAlphaComponent(0.35)
    shadow.set()
    color(0x0b1623).setFill();base.fill()
    NSGraphicsContext.restoreGraphicsState()
    NSGradient(starting:color(0x0b182b),ending:color(0x23415a))!.draw(in:base,angle:75)
    base.lineWidth=6;color(0x395b72).setStroke();base.stroke()
    let rook=shape([(266,756),(374,756),(374,664),(458,664),(458,756),(566,756),(566,664),(650,664),(650,756),(758,756),(758,586),(680,522),(700,344),(756,310),(756,256),(268,256),(268,310),(324,344),(344,522),(266,586)])
    let door=NSBezierPath()
    let r:CGFloat=pixels<=32 ? 100:86
    door.move(to:NSPoint(x:512-r,y:256))
    door.appendArc(withCenter:NSPoint(x:512,y:402),radius:r,startAngle:180,endAngle:0,clockwise:true)
    door.line(to:NSPoint(x:512+r,y:256));door.close()
    rook.append(door);rook.windingRule = .evenOdd
    NSGradient(starting:color(0x21bda9),ending:color(0xc3fff0))!.draw(in:rook,angle:80)
    if pixels>32 {
        NSGraphicsContext.saveGraphicsState()
        rook.addClip()
        color(0x106561).withAlphaComponent(0.28).setFill()
        shape([(340,523),(686,523),(758,590),(266,590)]).fill()
        color(0xedfffe).withAlphaComponent(0.38).setFill()
        shape([(268,310),(756,310),(700,344),(324,344)]).fill()
        NSGraphicsContext.restoreGraphicsState()
        let inner=NSBezierPath()
        inner.move(to:NSPoint(x:460,y:256))
        inner.appendArc(withCenter:NSPoint(x:512,y:402),radius:52,startAngle:180,endAngle:0,clockwise:true)
        inner.line(to:NSPoint(x:564,y:256))
        inner.lineWidth=16;color(0x57daca).setStroke();inner.stroke()
    }
    NSGraphicsContext.restoreGraphicsState()
    return bitmap.representation(using:.png,properties:[:])!
}
for size in [16,32,128,256,512] {
    for scale in [1,2] {
        let filename="icon_\(size)x\(size)"+(scale==2 ? "@2x":"")+".png"
        try render(size*scale).write(to:folder.appendingPathComponent(filename))
    }
}
