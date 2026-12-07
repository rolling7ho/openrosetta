import Foundation

public protocol ComputeProto {
    func compute(x: Int) throws -> Int
}

public enum DemoError: Error {
    case negative(Int)
}

public final class Worker: ComputeProto {
    private var bias: Int
    public init(bias: Int) { self.bias = bias }

    @_optimize(none)
    public func compute(x: Int) throws -> Int {
        if x < 0 { throw DemoError.negative(x) }
        return x + bias
    }
}

public func callGeneric<T: ComputeProto>(_ item: T, val: Int) throws -> Int {
    return try item.compute(x: val)
}

public func callExistential(_ item: any ComputeProto, val: Int) throws -> Int {
    return try item.compute(x: val)
}

public func readResilientURLPath(_ u: URL) -> Int {
    return u.path.utf8.count
}
