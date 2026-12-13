---
applyTo: "**/*.cs"
description: C# coding style
---
# C# coding style

Apply these rules to all C# code you write or change. They override the style of surrounding code.
Don't restyle files or members outside the task.

## Files, usings, namespaces
- `using` directives at the top of the file, outside the namespace, in alphabetical order (no System-first).
- Keep only usings the code needs. Remove ones your change made unused.
- Block-scoped namespaces (`namespace X.Y { }`), never file-scoped. The namespace follows the folder path.
- One top-level type per file, named like the file.

## Member order
1. const fields
2. private readonly fields
3. other private fields
4. public fields
5. constructors
6. events
7. properties
8. public methods
9. protected methods
10. internal methods
11. private methods
12. nested types

Static members follow the same order as instance members.

## Fields and naming
- One declaration per line. Never `const int a = 1, b = 2;`.
- private const: camelCase. public, internal and protected const: PascalCase.
- private fields (readonly or not): _camelCase.
- Primary constructor parameters: _camelCase (`IUserStore _store`). Other parameters: camelCase.

## Constructors
- 1 to 4 parameters and no logic: primary constructor.
- 5 or more parameters, or any validation or other work at construction: a normal constructor.
- With a primary constructor, don't copy parameters into fields, unless the value is checked or transformed
  in the field initializer. Then use only the field afterwards.
- One assignment per line.

## Parameters (constructors, methods and records)
Lambdas, including Minimal API handlers, are exempt from these wrapping rules.

- 3 or fewer: all on one line.
- 4 or more: each on its own line, aligned under the first one.

```csharp
public async Task<Result> UpdateAsync(int id,
                                      int userId,
                                      ApplyModel model,
                                      CancellationToken cancellationToken) {
```

## Statements and braces
- One statement per line.
- Opening brace on the same line; no space in `if(`, `foreach(`, `while(`.
- `else`, `catch` and `finally` start on a new line after the closing `}`.
- Properties: keep `get`/`set` on one line (`{ get; private set; }`) unless an accessor has an implementation
  that needs several statements.
- `if`, `else`, loops: braces only when the body has more than one statement. The body always starts on the next line.
- If one branch of an if/else chain needs braces, use them on all branches.

```csharp
if(user == null)
    return null;
```

## Object initializers
With two or more properties, put each on its own line. With one property, one line or several are both fine.

```csharp
var options = new CookieOptions {
    HttpOnly = true,
    Secure = _options.CookieSecure,
    Path = _options.CookiePath
};
```

## Async
- Methods returning Task or ValueTask end in `Async`.
- Accept a `CancellationToken` and pass it on to every call that takes one.

## Cleanliness
- No `#region`, commented-out code or empty catch blocks.
- Public API of a library (NuGet) has XML documentation comments.
- Every behavior change comes with a test, named `Method_Condition_Result` (no `Async` suffix needed).

## Before finishing
Run `dotnet build` and fix style warnings in the files you changed. Then check member order, parameter
wrapping, the constructor choice and object initializers yourself: the build does not verify them.
