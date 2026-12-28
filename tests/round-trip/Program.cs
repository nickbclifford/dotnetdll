// Compiled, rewritten and executed by tests/round_trip.rs. It prints what it computes, and what
// reflection says about its own metadata, so that a wrong row or a lost flag changes the output.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

[assembly: AssemblyMetadata("purpose", "round trip")]

namespace RoundTrip;

public enum Color : byte { Red = 1, Green = 2, Blue = 4 }

public interface IShape { double Area { get; } }

public interface INamed<out T> where T : class? { T Name { get; } }

[AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
public sealed class TagAttribute(string tag) : Attribute
{
    public string Tag { get; } = tag;
    public Color Color { get; set; } = Color.Red;
}

public abstract class Shape : IShape, INamed<string>, IComparable<Shape?>, IDisposable
{
    public string Name { get; init; } = "shape";
    public abstract double Area { get; }
    public int CompareTo(Shape? other) => Area.CompareTo(other?.Area ?? 0);
    void IDisposable.Dispose() => Console.WriteLine($"disposed {Name}");

    public sealed class Circle : Shape
    {
        public double Radius { get; set; } = 1.5;
        public override double Area => Math.Round(Math.PI * Radius * Radius, 3);

        public struct Center
        {
            public int X, Y;
            public readonly override string ToString() => $"({X}, {Y})";
        }
    }

    public sealed class Square : Shape
    {
        public double Side { get; set; } = 2;
        public override double Area => Side * Side;
    }
}

[StructLayout(LayoutKind.Explicit, Pack = 2, Size = 16)]
public struct Overlay
{
    [FieldOffset(0)] public int Whole;
    [FieldOffset(0)] public short Low;
    [FieldOffset(2)] public short High;
}

[StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Unicode)]
public struct Packed
{
    public byte First;
    public long Second;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 8)] public string Third;
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 3)] public int[] Fourth;
}

public class Store<TKey, [Tag("value", Color = Color.Blue)] TValue>
    where TKey : notnull, IComparable<TKey>
    where TValue : struct
{
    private readonly Dictionary<TKey, TValue> _values = [];
    private int _changes;

    public event EventHandler<TKey>? Changed;
    public event Action? Cleared { add => _changes++; remove => _changes--; }

    public int Changes => _changes;
    public TValue this[TKey key]
    {
        get => _values.TryGetValue(key, out var value) ? value : default;
        set { _values[key] = value; _changes++; Changed?.Invoke(this, key); }
    }

    public TResult Fold<TResult>(TResult seed, Func<TResult, TKey, TValue, TResult> step) where TResult : IFormattable
    {
        foreach (var pair in _values.OrderBy(p => p.Key)) seed = step(seed, pair.Key, pair.Value);
        return seed;
    }

    public class Entry<TNote>(TKey key, TNote note) where TNote : class, new()
    {
        public override string ToString() => $"{typeof(TKey).Name}/{typeof(TValue).Name}/{typeof(TNote).Name}: {key} {note}";
    }
}

public ref struct Slot<T>
{
    public ref T Target;
    public Slot(ref T target) => Target = ref target;
    public void Set(T value) => Target = value;
}

public static class Program
{
    [ThreadStatic] private static int s_calls;
    private const string Greeting = "héllo";
    private static readonly int[] Table = [3, 1, 4, 1, 5, 9, 2, 6];

    [DllImport("libc", EntryPoint = "getpid", SetLastError = true, BestFitMapping = false, ThrowOnUnmappableChar = true)]
    private static extern int GetProcessId();

    // Never called. Its marshalling descriptors are printed below.
    [DllImport("libc")]
    private static extern void Arrays(
        [MarshalAs(UnmanagedType.LPArray, SizeConst = 3)] int[] one,
        [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 3)] int[] two,
        [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 3, SizeConst = 2)] int[] three,
        int length);

    // The constraint has a modifier. The caller reads a ref field through a type with arguments.
    private static int Size<T>() where T : unmanaged => Unsafe.SizeOf<T>();
    private static int Read(ref int value) => new Slot<int>(ref value).Target;

    [MethodImpl(MethodImplOptions.AggressiveInlining)] private static int Inlined(int x) => x + 1;
    [MethodImpl(MethodImplOptions.AggressiveOptimization)] private static int Optimized(int x) => x * 2;
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)] private static int Plain(int x) => x - 1;
    [MethodImpl(MethodImplOptions.Synchronized)] private static int Locked(int x) => x * x;

    private static string Describe<T>(scoped T value) where T : allows ref struct => typeof(T).Name;

    private static IEnumerable<int> Fibonacci(int count)
    {
        var (a, b) = (0, 1);
        try
        {
            for (var i = 0; i < count; i++)
            {
                yield return a;
                (a, b) = (b, a + b);
            }
        }
        finally { Console.WriteLine("iterator finished"); }
    }

    private static async Task<int> SumAsync(IEnumerable<int> values, int delay = 1)
    {
        var sum = 0;
        foreach (var value in values)
        {
            await Task.Delay(delay);
            sum += value;
        }
        return sum;
    }

    private static async IAsyncEnumerable<string> LettersAsync()
    {
        foreach (var letter in "abc") { await Task.Yield(); yield return letter.ToString(); }
    }

    private static int Month(string name) => name switch
    {
        "january" => 1, "february" => 2, "march" => 3, "april" => 4, "may" => 5, "june" => 6,
        "july" => 7, "august" => 8, "september" => 9, "october" => 10, "november" => 11, "december" => 12,
        _ => throw new ArgumentOutOfRangeException(nameof(name), name, "not a month"),
    };

    private static string Handlers(int which)
    {
        var log = new List<string>();
        try
        {
            try
            {
                switch (which)
                {
                    case 0: throw new InvalidOperationException("zero");
                    case 1: throw new ArgumentException("one");
                    case 2: _ = Table[which * 100]; break;
                    case 3: log.Add("no throw"); break;
                    default: throw new Exception("other");
                }
            }
            catch (InvalidOperationException e) { log.Add(e.Message); }
            catch (ArgumentException e) when (e.Message.Length == 3) { log.Add("filtered " + e.Message); }
            finally { log.Add("finally"); }
        }
        catch (Exception e) { log.Add(e.GetType().Name); }
        return string.Join(",", log);
    }

    private static int Checked(int x)
    {
        try { return checked(x * 1_000_000); }
        catch (OverflowException) { return -1; }
    }

    public static async Task Main()
    {
        // Closures, captured by nested display classes
        var offset = 10;
        var adders = Enumerable.Range(0, 3).Select(i => (Func<int, int>)(x => x + i + offset)).ToList();
        offset = 20;
        Console.WriteLine(string.Join(" ", adders.Select(add => add(1))));
        int Local(int n) => n <= 1 ? 1 : n * Local(n - 1) + offset - 20;
        Console.WriteLine(Local(6));

        // Nested types and properties with defaults
        Shape[] shapes = [new Shape.Circle { Name = "circle" }, new Shape.Square()];
        Array.Sort(shapes);
        foreach (var shape in shapes)
            using (shape)
                Console.WriteLine($"{shape.Name} {shape.Area} {((IShape)shape).Area == shape.Area}");
        Console.WriteLine(new Shape.Circle.Center { X = 3, Y = 4 });

        // Generics, indexers and events
        var store = new Store<string, int>();
        store.Changed += (_, key) => Console.WriteLine($"changed {key}");
        store.Cleared += () => { };
        store["b"] = 2;
        store["a"] = 1;
        Console.WriteLine($"{store.Fold(0L, (sum, key, value) => sum * 10 + value + key.Length)} {store.Changes} {store["missing"]}");
        Console.WriteLine(new Store<string, int>.Entry<object>("k", new object()));
        var target = 5;
        new Slot<int>(ref target).Set(6);
        Console.WriteLine($"{target} {Describe<Span<int>>(default)} {Describe("")} {Read(ref target)} {Size<Guid>()}");

        // Iterator, async methods, string switch and exception handlers
        Console.WriteLine(string.Join(" ", Fibonacci(10)));
        Console.WriteLine(await SumAsync(Fibonacci(6)));
        await foreach (var letter in LettersAsync()) Console.Write(letter);
        Console.WriteLine();
        Console.WriteLine($"{Month("march")} {Month("november")}");
        try { Month("smarch"); } catch (ArgumentOutOfRangeException e) { Console.WriteLine(e.ParamName); }
        for (var i = 0; i < 5; i++) Console.WriteLine(Handlers(i));
        Console.WriteLine($"{Checked(5)} {Checked(5000)} {++s_calls} {Greeting} {Greeting.Length}{""}");

        // Data stored in the image
        ReadOnlySpan<long> longs = [1L << 40, -2, 3];
        ReadOnlySpan<byte> bytes = [1, 2, 3, 4, 5];
        ReadOnlySpan<char> chars = ['x', 'y', 'z', 'w'];
        Console.WriteLine($"{longs[0] + longs[1]} {bytes[4]} {chars[3]} {Table.Sum()} {"utf8"u8.Length}");
        long[,] grid = { { 1, 2, 3 }, { 4, 5, 6 } };
        Console.WriteLine($"{grid[1, 2]} {grid.Length}");

        // Layout, P/Invoke and implementation flags
        var overlay = new Overlay { Low = 1, High = 2 };
        Console.WriteLine($"{overlay.Whole} {Unsafe.SizeOf<Overlay>()} {Marshal.SizeOf<Packed>()}");
        Console.WriteLine(OperatingSystem.IsWindows() || GetProcessId() == Environment.ProcessId);
        Console.WriteLine(Inlined(1) + Optimized(2) + Plain(3) + Locked(4));

        Reflect();
    }

    private static void Reflect()
    {
        const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static
            | BindingFlags.Instance | BindingFlags.DeclaredOnly;
        static string Attributes(IEnumerable<CustomAttributeData> data) =>
            string.Join(";", data.Select(a => a.ToString()).Order(StringComparer.Ordinal));

        var assembly = typeof(Program).Assembly;
        Console.WriteLine(Attributes(assembly.GetCustomAttributesData()));
        foreach (var type in assembly.GetTypes().OrderBy(t => t.FullName, StringComparer.Ordinal))
        {
            Console.WriteLine($"{type.FullName} in {type.DeclaringType?.Name} : {type.BaseType} | {type.Attributes} | {Attributes(type.GetCustomAttributesData())}");
            var layout = type.StructLayoutAttribute;
            if (layout is not null) Console.WriteLine($"  layout {layout.Value} {layout.Pack} {layout.Size} {layout.CharSet}");
            foreach (var parameter in type.GetGenericArguments()) Generic(parameter);
            foreach (var name in type.GetInterfaces().Select(i => i.ToString()).Order(StringComparer.Ordinal))
                Console.WriteLine($"  implements {name}");
            foreach (var member in type.GetMembers(All).OrderBy(m => m.MemberType).ThenBy(m => m.ToString(), StringComparer.Ordinal))
            {
                Console.WriteLine($"  {member.MemberType} {member} | {Attributes(member.GetCustomAttributesData())}");
                switch (member)
                {
                    case FieldInfo field:
                        Console.WriteLine($"    {field.Attributes} {(field.IsLiteral ? field.GetRawConstantValue() : null)}");
                        break;
                    case PropertyInfo property:
                        Console.WriteLine($"    {property.Attributes} {property.GetMethod?.Name} {property.SetMethod?.Name}");
                        break;
                    case EventInfo @event:
                        Console.WriteLine($"    {@event.Attributes} {@event.AddMethod?.Name} {@event.RemoveMethod?.Name}");
                        break;
                    case MethodBase method:
                        Console.WriteLine($"    {method.Attributes} | {method.MethodImplementationFlags:X}");
                        foreach (var parameter in method.GetParameters())
                            Console.WriteLine($"    {parameter} {parameter.Attributes} {parameter.RawDefaultValue} {Attributes(parameter.GetCustomAttributesData())}");
                        if (method.IsGenericMethod)
                            foreach (var parameter in method.GetGenericArguments()) Generic(parameter);
                        break;
                }
            }
        }

        static void Generic(Type parameter) => Console.WriteLine(
            $"    <{parameter.Name}> {parameter.GenericParameterAttributes} "
            + $"[{string.Join(", ", parameter.GetGenericParameterConstraints().Select(c => c.ToString()).Order(StringComparer.Ordinal))}] "
            + Attributes(parameter.GetCustomAttributesData()));
    }
}
