# MITRE CWE 5.0 bilgi tabanı (Open WebUI için)

Bu dosya `cwe.json` dosyasının Open WebUI Knowledge bölümüne yüklenecek Markdown biçimidir. Kaynak ve lisans: `CWE-NOTICE.md`.

## CWE-5: J2EE Misconfiguration: Data Transmission Without Encryption

The product uses J2EE with a configuration that transmits data without encryption.

Kaynak: https://cwe.mitre.org/data/definitions/5.html

## CWE-6: J2EE Misconfiguration: Insufficient Session-ID Length

The J2EE application is configured to use an insufficient session ID length.

Kaynak: https://cwe.mitre.org/data/definitions/6.html

## CWE-7: J2EE Misconfiguration: Missing Custom Error Page

The product has a J2EE component that does not have a custom error page.

Kaynak: https://cwe.mitre.org/data/definitions/7.html

## CWE-8: J2EE Misconfiguration: Entity Bean Declared Remote

The J2EE application exposes a remote interface for an entity bean, but it also exposes methods that get or set the bean's data.

Kaynak: https://cwe.mitre.org/data/definitions/8.html

## CWE-9: J2EE Misconfiguration: Weak Access Permissions for EJB Methods

If elevated access rights are assigned to EJB methods, then an attacker can take advantage of the permissions to exploit the product.

Kaynak: https://cwe.mitre.org/data/definitions/9.html

## CWE-11: ASP.NET Misconfiguration: Creating Debug Binary

The product has an ASP .NET component that contains a debug binary.

Kaynak: https://cwe.mitre.org/data/definitions/11.html

## CWE-12: ASP.NET Misconfiguration: Missing Custom Error Page

An ASP .NET application must enable custom error pages in order to prevent attackers from mining information from the framework's built-in responses.

Kaynak: https://cwe.mitre.org/data/definitions/12.html

## CWE-13: ASP.NET Misconfiguration: Password in Configuration File

Storing a plaintext password in a configuration file allows anyone who can read the file access to the password-protected resource making them an easy target for attackers.

Kaynak: https://cwe.mitre.org/data/definitions/13.html

## CWE-14: Compiler Removal of Code to Clear Buffers

Sensitive memory is cleared according to the source code, but compiler optimizations leave the memory untouched when it is not read from again, aka "dead store removal."

Kaynak: https://cwe.mitre.org/data/definitions/14.html

## CWE-15: External Control of System or Configuration Setting

One or more system settings or configuration elements can be externally controlled by a user.

Kaynak: https://cwe.mitre.org/data/definitions/15.html

## CWE-20: Improper Input Validation

The product receives input or data, but it does not validate or incorrectly validates that the input has the properties that are required to process the data safely and correctly.

Kaynak: https://cwe.mitre.org/data/definitions/20.html

## CWE-22: Improper Limitation of a Pathname to a Restricted Directory

The product uses external input to construct a pathname that is intended to identify a file or directory that is located underneath a restricted parent directory, but the product does not properly neutralize special elements within the pathname that can cause the pathname to resolve to a location that is outside of the restricted directory.

Kaynak: https://cwe.mitre.org/data/definitions/22.html

## CWE-23: Relative Path Traversal

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize sequences such as ".." that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/23.html

## CWE-24: Path Traversal: '../filedir'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize "../" sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/24.html

## CWE-25: Path Traversal: '/../filedir'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize "/../" sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/25.html

## CWE-26: Path Traversal: '/dir/../filename'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize "/dir/../filename" sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/26.html

## CWE-27: Path Traversal: 'dir/../../filename'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize multiple internal "../" sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/27.html

## CWE-28: Path Traversal: '..\filedir'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize "..\" sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/28.html

## CWE-29: Path Traversal: '\..\filename'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '\..\filename' (leading backslash dot dot) sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/29.html

## CWE-30: Path Traversal: '\dir\..\filename'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '\dir\..\filename' (leading backslash dot dot) sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/30.html

## CWE-31: Path Traversal: 'dir\..\..\filename'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize 'dir\..\..\filename' (multiple internal backslash dot dot) sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/31.html

## CWE-32: Path Traversal: '...' (Triple Dot)

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '...' (triple dot) sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/32.html

## CWE-33: Path Traversal: '....' (Multiple Dot)

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '....' (multiple dot) sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/33.html

## CWE-34: Path Traversal: '....//'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '....//' (doubled dot dot slash) sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/34.html

## CWE-35: Path Traversal: '.../...//'

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize '.../...//' (doubled triple dot slash) sequences that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/35.html

## CWE-36: Absolute Path Traversal

The product uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize absolute path sequences such as "/abs/path" that can resolve to a location that is outside of that directory.

Kaynak: https://cwe.mitre.org/data/definitions/36.html

## CWE-37: Path Traversal: '/absolute/pathname/here'

The product accepts input in the form of a slash absolute path ('/absolute/pathname/here') without appropriate neutralization.

Kaynak: https://cwe.mitre.org/data/definitions/37.html

## CWE-38: Path Traversal: '\absolute\pathname\here'

The product accepts input in the form of a backslash absolute path ('\absolute\pathname\here') without appropriate neutralization.

Kaynak: https://cwe.mitre.org/data/definitions/38.html

## CWE-39: Path Traversal: 'C:dirname'

The product accepts input that contains a drive letter or Windows volume letter ('C:dirname') that potentially redirects access to an unintended location or arbitrary file.

Kaynak: https://cwe.mitre.org/data/definitions/39.html

## CWE-40: Path Traversal: '\\UNC\share\name\' (Windows UNC Share)

The product accepts input that identifies a Windows UNC share ('\\UNC\share\name') that potentially redirects access to an unintended location or arbitrary file.

Kaynak: https://cwe.mitre.org/data/definitions/40.html

## CWE-41: Improper Resolution of Path Equivalence

The product is vulnerable to file system contents disclosure through path equivalence. Path equivalence involves the use of special characters in file and directory names. The associated manipulations are intended to generate multiple names for the same object.

Kaynak: https://cwe.mitre.org/data/definitions/41.html

## CWE-42: Path Equivalence: 'filename.' (Trailing Dot)

The product accepts path input in the form of trailing dot ('filedir.') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/42.html

## CWE-43: Path Equivalence: 'filename....' (Multiple Trailing Dot)

The product accepts path input in the form of multiple trailing dot ('filedir....') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/43.html

## CWE-44: Path Equivalence: 'file.name' (Internal Dot)

The product accepts path input in the form of internal dot ('file.ordir') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/44.html

## CWE-45: Path Equivalence: 'file...name' (Multiple Internal Dot)

The product accepts path input in the form of multiple internal dot ('file...dir') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/45.html

## CWE-46: Path Equivalence: 'filename ' (Trailing Space)

The product accepts path input in the form of trailing space ('filedir ') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/46.html

## CWE-47: Path Equivalence: ' filename' (Leading Space)

The product accepts path input in the form of leading space (' filedir') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/47.html

## CWE-48: Path Equivalence: 'file name' (Internal Whitespace)

The product accepts path input in the form of internal space ('file(SPACE)name') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/48.html

## CWE-49: Path Equivalence: 'filename/' (Trailing Slash)

The product accepts path input in the form of trailing slash ('filedir/') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/49.html

## CWE-50: Path Equivalence: '//multiple/leading/slash'

The product accepts path input in the form of multiple leading slash ('//multiple/leading/slash') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/50.html

## CWE-51: Path Equivalence: '/multiple//internal/slash'

The product accepts path input in the form of multiple internal slash ('/multiple//internal/slash/') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/51.html

## CWE-52: Path Equivalence: '/multiple/trailing/slash//'

The product accepts path input in the form of multiple trailing slash ('/multiple/trailing/slash//') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/52.html

## CWE-53: Path Equivalence: '\multiple\\internal\backslash'

The product accepts path input in the form of multiple internal backslash ('\multiple\trailing\\slash') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/53.html

## CWE-54: Path Equivalence: 'filedir\' (Trailing Backslash)

The product accepts path input in the form of trailing backslash ('filedir\') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/54.html

## CWE-55: Path Equivalence: '/./' (Single Dot Directory)

The product accepts path input in the form of single dot directory exploit ('/./') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/55.html

## CWE-56: Path Equivalence: 'filedir*' (Wildcard)

The product accepts path input in the form of asterisk wildcard ('filedir*') without appropriate validation, which can lead to ambiguous path resolution and allow an attacker to traverse the file system to unintended locations or access arbitrary files.

Kaynak: https://cwe.mitre.org/data/definitions/56.html

## CWE-57: Path Equivalence: 'fakedir/../realdir/filename'

The product contains protection mechanisms to restrict access to 'realdir/filename', but it constructs pathnames using external input in the form of 'fakedir/../realdir/filename' that are not handled by those mechanisms. This allows attackers to perform unauthorized actions against the targeted file.

Kaynak: https://cwe.mitre.org/data/definitions/57.html

## CWE-58: Path Equivalence: Windows 8.3 Filename

The product contains a protection mechanism that restricts access to a long filename on a Windows operating system, but it does not properly restrict access to the equivalent short "8.3" filename.

Kaynak: https://cwe.mitre.org/data/definitions/58.html

## CWE-59: Improper Link Resolution Before File Access

The product attempts to access a file based on the filename, but it does not properly prevent that filename from identifying a link or shortcut that resolves to an unintended resource.

Kaynak: https://cwe.mitre.org/data/definitions/59.html

## CWE-61: UNIX Symbolic Link (Symlink) Following

The product, when opening a file or directory, does not sufficiently account for when the file is a symbolic link that resolves to a target outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.

Kaynak: https://cwe.mitre.org/data/definitions/61.html

## CWE-62: UNIX Hard Link

The product, when opening a file or directory, does not sufficiently account for when the name is associated with a hard link to a target that is outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.

Kaynak: https://cwe.mitre.org/data/definitions/62.html

## CWE-64: Windows Shortcut Following (.LNK)

The product, when opening a file or directory, does not sufficiently handle when the file is a Windows shortcut (.LNK) whose target is outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.

Kaynak: https://cwe.mitre.org/data/definitions/64.html

## CWE-65: Windows Hard Link

The product, when opening a file or directory, does not sufficiently handle when the name is associated with a hard link to a target that is outside of the intended control sphere. This could allow an attacker to cause the product to operate on unauthorized files.

Kaynak: https://cwe.mitre.org/data/definitions/65.html

## CWE-66: Improper Handling of File Names that Identify Virtual Resources

The product does not handle or incorrectly handles a file name that identifies a "virtual" resource that is not directly specified within the directory that is associated with the file name.

Kaynak: https://cwe.mitre.org/data/definitions/66.html

## CWE-67: Improper Handling of Windows Device Names

The product constructs pathnames from user input, but it does not handle or incorrectly handles a pathname containing a Windows device name such as AUX or CON. This typically leads to denial of service or an information exposure when the application attempts to process the pathname as a regular file.

Kaynak: https://cwe.mitre.org/data/definitions/67.html

## CWE-69: Improper Handling of Windows ::DATA Alternate Data Stream

The product does not properly prevent access to, or detect usage of, alternate data streams (ADS).

Kaynak: https://cwe.mitre.org/data/definitions/69.html

## CWE-72: Improper Handling of Apple HFS+ Alternate Data Stream Path

The product does not properly handle special paths that may identify the data or resource fork of a file on the HFS+ file system.

Kaynak: https://cwe.mitre.org/data/definitions/72.html

## CWE-73: External Control of File Name or Path

The product allows user input to control or influence paths or file names that are used in filesystem operations.

Kaynak: https://cwe.mitre.org/data/definitions/73.html

## CWE-74: Improper Neutralization of Special Elements in Output Used by a Downstream Component

The product constructs all or part of a command, data structure, or record using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify how it is parsed or interpreted when it is sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/74.html

## CWE-75: Failure to Sanitize Special Elements into a Different Plane

The product does not adequately filter user-controlled input for special elements with control implications.

Kaynak: https://cwe.mitre.org/data/definitions/75.html

## CWE-76: Improper Neutralization of Equivalent Special Elements

The product correctly neutralizes certain special elements, but it improperly neutralizes equivalent special elements.

Kaynak: https://cwe.mitre.org/data/definitions/76.html

## CWE-77: Improper Neutralization of Special Elements used in a Command

The product constructs all or part of a command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended command when it is sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/77.html

## CWE-78: Improper Neutralization of Special Elements used in an OS Command

The product constructs all or part of an OS command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command before it is sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/78.html

## CWE-79: Improper Neutralization of Input During Web Page Generation

The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.

Kaynak: https://cwe.mitre.org/data/definitions/79.html

## CWE-80: Improper Neutralization of Script-Related HTML Tags in a Web Page

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special characters such as "<", ">", and "&" that could be interpreted as web-scripting elements when they are sent to a downstream component that processes web pages.

Kaynak: https://cwe.mitre.org/data/definitions/80.html

## CWE-81: Improper Neutralization of Script in an Error Message Web Page

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special characters that could be interpreted as web-scripting elements when they are sent to an error page.

Kaynak: https://cwe.mitre.org/data/definitions/81.html

## CWE-82: Improper Neutralization of Script in Attributes of IMG Tags in a Web Page

The web application does not neutralize or incorrectly neutralizes scripting elements within attributes of HTML IMG tags, such as the src attribute.

Kaynak: https://cwe.mitre.org/data/definitions/82.html

## CWE-83: Improper Neutralization of Script in Attributes in a Web Page

The product does not neutralize or incorrectly neutralizes "javascript:" or other URIs from dangerous attributes within tags, such as onmouseover, onload, onerror, or style.

Kaynak: https://cwe.mitre.org/data/definitions/83.html

## CWE-84: Improper Neutralization of Encoded URI Schemes in a Web Page

The web application improperly neutralizes user-controlled input for executable script disguised with URI encodings.

Kaynak: https://cwe.mitre.org/data/definitions/84.html

## CWE-85: Doubled Character XSS Manipulations

The web application does not filter user-controlled input for executable script disguised using doubling of the involved characters.

Kaynak: https://cwe.mitre.org/data/definitions/85.html

## CWE-86: Improper Neutralization of Invalid Characters in Identifiers in Web Pages

The product does not neutralize or incorrectly neutralizes invalid characters or byte sequences in the middle of tag names, URI schemes, and other identifiers.

Kaynak: https://cwe.mitre.org/data/definitions/86.html

## CWE-87: Improper Neutralization of Alternate XSS Syntax

The product does not neutralize or incorrectly neutralizes user-controlled input for alternate script syntax.

Kaynak: https://cwe.mitre.org/data/definitions/87.html

## CWE-88: Improper Neutralization of Argument Delimiters in a Command

The product constructs a string for a command to be executed by a separate component in another control sphere, but it does not properly delimit the intended arguments, options, or switches within that command string.

Kaynak: https://cwe.mitre.org/data/definitions/88.html

## CWE-89: Improper Neutralization of Special Elements used in an SQL Command

The product constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component. Without sufficient removal or quoting of SQL syntax in user-controllable inputs, the generated SQL query can cause those inputs to be interpreted as SQL instead of ordinary user data.

Kaynak: https://cwe.mitre.org/data/definitions/89.html

## CWE-90: Improper Neutralization of Special Elements used in an LDAP Query

The product constructs all or part of an LDAP query using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended LDAP query when it is sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/90.html

## CWE-91: XML Injection

The product does not properly neutralize special elements that are used in XML, allowing attackers to modify the syntax, content, or commands of the XML before it is processed by an end system.

Kaynak: https://cwe.mitre.org/data/definitions/91.html

## CWE-93: Improper Neutralization of CRLF Sequences

The product uses CRLF (carriage return line feeds) as a special element, e.g. to separate lines or records, but it does not neutralize or incorrectly neutralizes CRLF sequences from inputs.

Kaynak: https://cwe.mitre.org/data/definitions/93.html

## CWE-94: Improper Control of Generation of Code

The product constructs all or part of a code segment using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the syntax or behavior of the intended code segment.

Kaynak: https://cwe.mitre.org/data/definitions/94.html

## CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before using the input in a dynamic evaluation call (e.g. "eval").

Kaynak: https://cwe.mitre.org/data/definitions/95.html

## CWE-96: Improper Neutralization of Directives in Statically Saved Code

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes code syntax before inserting the input into an executable resource, such as a library, configuration file, or template.

Kaynak: https://cwe.mitre.org/data/definitions/96.html

## CWE-97: Improper Neutralization of Server-Side Includes (SSI) Within a Web Page

The product generates a web page, but does not neutralize or incorrectly neutralizes user-controllable input that could be interpreted as a server-side include (SSI) directive.

Kaynak: https://cwe.mitre.org/data/definitions/97.html

## CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program

The PHP application receives input from an upstream component, but it does not restrict or incorrectly restricts the input before its usage in "require," "include," or similar functions.

Kaynak: https://cwe.mitre.org/data/definitions/98.html

## CWE-99: Improper Control of Resource Identifiers

The product receives input from an upstream component, but it does not restrict or incorrectly restricts the input before it is used as an identifier for a resource that may be outside the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/99.html

## CWE-102: Struts: Duplicate Validation Forms

The product uses multiple Struts validation forms with the same name.

Kaynak: https://cwe.mitre.org/data/definitions/102.html

## CWE-103: Struts: Incomplete validate() Method Definition

The product has a validator form that either does not define a validate() method, or defines a validate() method but does not call super.validate().

Kaynak: https://cwe.mitre.org/data/definitions/103.html

## CWE-104: Struts: Form Bean Does Not Extend Validation Class

If a form bean does not extend an ActionForm subclass of the Validator framework, it can expose the application to other weaknesses related to insufficient input validation.

Kaynak: https://cwe.mitre.org/data/definitions/104.html

## CWE-105: Struts: Form Field Without Validator

The product has a form field that is not validated by a corresponding validation form, which can introduce other weaknesses related to insufficient input validation.

Kaynak: https://cwe.mitre.org/data/definitions/105.html

## CWE-106: Struts: Plug-in Framework not in Use

When an application does not use an input validation framework such as the Struts Validator, there is a greater risk of introducing weaknesses related to insufficient input validation.

Kaynak: https://cwe.mitre.org/data/definitions/106.html

## CWE-107: Struts: Unused Validation Form

An unused validation form indicates that validation logic is not up-to-date.

Kaynak: https://cwe.mitre.org/data/definitions/107.html

## CWE-108: Struts: Unvalidated Action Form

The product contains a Struts Action Form that does not have a corresponding validation form.

Kaynak: https://cwe.mitre.org/data/definitions/108.html

## CWE-109: Struts: Validator Turned Off

Automatic filtering via a Struts bean has been turned off, which disables the Struts Validator and custom validation logic. This exposes the application to other weaknesses related to insufficient input validation.

Kaynak: https://cwe.mitre.org/data/definitions/109.html

## CWE-110: Struts: Validator Without Form Field

Validation fields that do not appear in forms they are associated with indicate that the validation logic is out of date.

Kaynak: https://cwe.mitre.org/data/definitions/110.html

## CWE-111: Direct Use of Unsafe JNI

When a Java application uses the Java Native Interface (JNI) to call code written in another programming language, it can expose the application to weaknesses in that code, even if those weaknesses cannot occur in Java.

Kaynak: https://cwe.mitre.org/data/definitions/111.html

## CWE-112: Missing XML Validation

The product accepts XML from an untrusted source but does not validate the XML against the proper schema.

Kaynak: https://cwe.mitre.org/data/definitions/112.html

## CWE-113: Improper Neutralization of CRLF Sequences in HTTP Headers

The product receives data from an HTTP agent/component (e.g., web server, proxy, browser, etc.), but it does not neutralize or incorrectly neutralizes CR and LF characters before the data is included in outgoing HTTP headers.

Kaynak: https://cwe.mitre.org/data/definitions/113.html

## CWE-114: Process Control

Executing commands or loading libraries from an untrusted source or in an untrusted environment can cause an application to execute malicious commands (and payloads) on behalf of an attacker.

Kaynak: https://cwe.mitre.org/data/definitions/114.html

## CWE-115: Misinterpretation of Input

The product misinterprets an input, whether from an attacker or another product, in a security-relevant fashion.

Kaynak: https://cwe.mitre.org/data/definitions/115.html

## CWE-116: Improper Encoding or Escaping of Output

The product prepares a structured message for communication with another component, but encoding or escaping of the data is either missing or done incorrectly. As a result, the intended structure of the message is not preserved.

Kaynak: https://cwe.mitre.org/data/definitions/116.html

## CWE-117: Improper Output Neutralization for Logs

The product constructs a log message from external input, but it does not neutralize or incorrectly neutralizes special elements when the message is written to a log file.

Kaynak: https://cwe.mitre.org/data/definitions/117.html

## CWE-118: Incorrect Access of Indexable Resource

The product does not restrict or incorrectly restricts operations within the boundaries of a resource that is accessed using an index or pointer, such as memory or files.

Kaynak: https://cwe.mitre.org/data/definitions/118.html

## CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer

The product performs operations on a memory buffer, but it reads from or writes to a memory location outside the buffer's intended boundary.

Kaynak: https://cwe.mitre.org/data/definitions/119.html

## CWE-120: Buffer Copy without Checking Size of Input

The product copies an input buffer to an output buffer without verifying that the size of the input buffer is less than the size of the output buffer.

Kaynak: https://cwe.mitre.org/data/definitions/120.html

## CWE-121: Stack-based Buffer Overflow

The product writes past the end of a buffer that was allocated on the stack.

Kaynak: https://cwe.mitre.org/data/definitions/121.html

## CWE-122: Heap-based Buffer Overflow

The product writes past the end of a buffer that was allocated on the heap.

Kaynak: https://cwe.mitre.org/data/definitions/122.html

## CWE-123: Write-what-where Condition

Any condition where the attacker has the ability to write an arbitrary value to an arbitrary location, often as the result of a buffer overflow.

Kaynak: https://cwe.mitre.org/data/definitions/123.html

## CWE-124: Buffer Underwrite

The product writes to a buffer using an index or pointer that references a memory location prior to the beginning of the buffer.

Kaynak: https://cwe.mitre.org/data/definitions/124.html

## CWE-125: Out-of-bounds Read

The product reads data past the end, or before the beginning, of the intended buffer.

Kaynak: https://cwe.mitre.org/data/definitions/125.html

## CWE-126: Buffer Over-read

The product reads from a buffer using buffer access mechanisms such as indexes or pointers that reference memory locations after the targeted buffer.

Kaynak: https://cwe.mitre.org/data/definitions/126.html

## CWE-127: Buffer Under-read

The product reads from a buffer using buffer access mechanisms such as indexes or pointers that reference memory locations prior to the targeted buffer.

Kaynak: https://cwe.mitre.org/data/definitions/127.html

## CWE-128: Wrap-around Error

Wrap around errors occur whenever a value is incremented past the maximum value for its type and therefore "wraps around" to a very small, negative, or undefined value.

Kaynak: https://cwe.mitre.org/data/definitions/128.html

## CWE-129: Improper Validation of Array Index

The product uses untrusted input when calculating or using an array index, but the product does not validate or incorrectly validates the index to ensure the index references a valid position within the array.

Kaynak: https://cwe.mitre.org/data/definitions/129.html

## CWE-130: Improper Handling of Length Parameter Inconsistency

The product parses a formatted message or structure, but it does not handle or incorrectly handles a length field that is inconsistent with the actual length of the associated data.

Kaynak: https://cwe.mitre.org/data/definitions/130.html

## CWE-131: Incorrect Calculation of Buffer Size

The product does not correctly calculate the size to be used when allocating a buffer.

Kaynak: https://cwe.mitre.org/data/definitions/131.html

## CWE-134: Use of Externally-Controlled Format String

The product uses a function that accepts a format string as an argument, but the format string originates from an external source.

Kaynak: https://cwe.mitre.org/data/definitions/134.html

## CWE-135: Incorrect Calculation of Multi-Byte String Length

The product does not correctly calculate the length of strings that can contain wide or multi-byte characters.

Kaynak: https://cwe.mitre.org/data/definitions/135.html

## CWE-138: Improper Neutralization of Special Elements

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as control elements or syntactic markers when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/138.html

## CWE-140: Improper Neutralization of Delimiters

The product does not neutralize or incorrectly neutralizes delimiters.

Kaynak: https://cwe.mitre.org/data/definitions/140.html

## CWE-141: Improper Neutralization of Parameter/Argument Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as parameter or argument delimiters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/141.html

## CWE-142: Improper Neutralization of Value Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as value delimiters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/142.html

## CWE-143: Improper Neutralization of Record Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as record delimiters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/143.html

## CWE-144: Improper Neutralization of Line Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as line delimiters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/144.html

## CWE-145: Improper Neutralization of Section Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as section delimiters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/145.html

## CWE-146: Improper Neutralization of Expression/Command Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as expression or command delimiters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/146.html

## CWE-147: Improper Neutralization of Input Terminators

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as input terminators when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/147.html

## CWE-148: Improper Neutralization of Input Leaders

The product does not properly handle when a leading character or sequence ("leader") is missing or malformed, or if multiple leaders are used when only one should be allowed.

Kaynak: https://cwe.mitre.org/data/definitions/148.html

## CWE-149: Improper Neutralization of Quoting Syntax

Quotes injected into a product can be used to compromise a system. As data are parsed, an injected/absent/duplicate/malformed use of quotes may cause the process to take unexpected actions.

Kaynak: https://cwe.mitre.org/data/definitions/149.html

## CWE-150: Improper Neutralization of Escape, Meta, or Control Sequences

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as escape, meta, or control character sequences when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/150.html

## CWE-151: Improper Neutralization of Comment Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as comment delimiters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/151.html

## CWE-152: Improper Neutralization of Macro Symbols

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as macro symbols when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/152.html

## CWE-153: Improper Neutralization of Substitution Characters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as substitution characters when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/153.html

## CWE-154: Improper Neutralization of Variable Name Delimiters

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as variable name delimiters when they are sent to a downstream component, such as a "$" that could be used to access an environment variable.

Kaynak: https://cwe.mitre.org/data/definitions/154.html

## CWE-155: Improper Neutralization of Wildcards or Matching Symbols

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as wildcards or matching symbols when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/155.html

## CWE-156: Improper Neutralization of Whitespace

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as whitespace when they are sent to a downstream component, e.g., space or tab.

Kaynak: https://cwe.mitre.org/data/definitions/156.html

## CWE-157: Failure to Sanitize Paired Delimiters

The product does not properly handle the characters that are used to mark the beginning and ending of a group of entities, such as parentheses, brackets, and braces.

Kaynak: https://cwe.mitre.org/data/definitions/157.html

## CWE-158: Improper Neutralization of Null Byte or NUL Character

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes NUL characters or null bytes when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/158.html

## CWE-159: Improper Handling of Invalid Use of Special Elements

The product does not properly filter, remove, quote, or otherwise manage the invalid use of special elements in user-controlled input, which could cause adverse effect on its behavior and integrity.

Kaynak: https://cwe.mitre.org/data/definitions/159.html

## CWE-160: Improper Neutralization of Leading Special Elements

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes leading special elements that could be interpreted in unexpected ways when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/160.html

## CWE-161: Improper Neutralization of Multiple Leading Special Elements

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes multiple leading special elements that could be interpreted in unexpected ways when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/161.html

## CWE-162: Improper Neutralization of Trailing Special Elements

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes trailing special elements that could be interpreted in unexpected ways when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/162.html

## CWE-163: Improper Neutralization of Multiple Trailing Special Elements

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes multiple trailing special elements that could be interpreted in unexpected ways when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/163.html

## CWE-164: Improper Neutralization of Internal Special Elements

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes internal special elements that could be interpreted in unexpected ways when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/164.html

## CWE-165: Improper Neutralization of Multiple Internal Special Elements

The product receives input from an upstream component, but it does not neutralize or incorrectly neutralizes multiple internal special elements that could be interpreted in unexpected ways when they are sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/165.html

## CWE-166: Improper Handling of Missing Special Element

The product receives input from an upstream component, but it does not handle or incorrectly handles when an expected special element is missing.

Kaynak: https://cwe.mitre.org/data/definitions/166.html

## CWE-167: Improper Handling of Additional Special Element

The product receives input from an upstream component, but it does not handle or incorrectly handles when an additional unexpected special element is provided.

Kaynak: https://cwe.mitre.org/data/definitions/167.html

## CWE-168: Improper Handling of Inconsistent Special Elements

The product does not properly handle input in which an inconsistency exists between two or more special characters or reserved words.

Kaynak: https://cwe.mitre.org/data/definitions/168.html

## CWE-170: Improper Null Termination

The product does not terminate or incorrectly terminates a string or array with a null character or equivalent terminator.

Kaynak: https://cwe.mitre.org/data/definitions/170.html

## CWE-172: Improper Encoding or Decoding of Data

The product does not properly encode or decode data, resulting in unexpected values that are not equivalent to the original data.

Kaynak: https://cwe.mitre.org/data/definitions/172.html

## CWE-173: Improper Handling of Alternate Encoding

The product does not properly handle when an input uses an alternate encoding that is valid for the control sphere to which the input is being sent.

Kaynak: https://cwe.mitre.org/data/definitions/173.html

## CWE-174: Double Decoding of the Same Data

The product decodes the same input twice.

Kaynak: https://cwe.mitre.org/data/definitions/174.html

## CWE-175: Improper Handling of Mixed Encoding

The product does not properly handle when the same input uses several different (mixed) encodings.

Kaynak: https://cwe.mitre.org/data/definitions/175.html

## CWE-176: Improper Handling of Unicode Encoding

The product does not properly handle when an input contains Unicode encoding.

Kaynak: https://cwe.mitre.org/data/definitions/176.html

## CWE-177: Improper Handling of URL Encoding (Hex Encoding)

The product does not properly handle when all or part of an input has been URL encoded.

Kaynak: https://cwe.mitre.org/data/definitions/177.html

## CWE-178: Improper Handling of Case Sensitivity

The product does not properly account for differences in case sensitivity when accessing or determining the properties of a resource, leading to inconsistent results.

Kaynak: https://cwe.mitre.org/data/definitions/178.html

## CWE-179: Incorrect Behavior Order: Early Validation

The product validates input before applying protection mechanisms that modify the input.

Kaynak: https://cwe.mitre.org/data/definitions/179.html

## CWE-180: Incorrect Behavior Order: Validate Before Canonicalize

The product validates input before it is canonicalized.

Kaynak: https://cwe.mitre.org/data/definitions/180.html

## CWE-181: Incorrect Behavior Order: Validate Before Filter

The product validates data before it has been filtered, which prevents the product from detecting data that becomes invalid after the filtering step.

Kaynak: https://cwe.mitre.org/data/definitions/181.html

## CWE-182: Collapse of Data into Unsafe Value

The product filters data in a way that causes it to be reduced or "collapsed" into an unsafe value that violates an expected security property.

Kaynak: https://cwe.mitre.org/data/definitions/182.html

## CWE-183: Permissive List of Allowed Inputs

The product implements a protection mechanism that relies on a list of inputs (or properties of inputs) that are explicitly allowed by policy because the inputs are assumed to be safe, but the list is too permissive - that is, it allows an input that is unsafe, leading to resultant weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/183.html

## CWE-184: Incomplete List of Disallowed Inputs

The product implements a protection mechanism that relies on a list of inputs (or properties of inputs) that are not allowed by policy or otherwise require other action to neutralize before additional processing takes place, but the list is incomplete.

Kaynak: https://cwe.mitre.org/data/definitions/184.html

## CWE-185: Incorrect Regular Expression

The product specifies a regular expression in a way that causes data to be improperly matched or compared.

Kaynak: https://cwe.mitre.org/data/definitions/185.html

## CWE-186: Overly Restrictive Regular Expression

A regular expression is overly restrictive in a way that does not match all intended values.

Kaynak: https://cwe.mitre.org/data/definitions/186.html

## CWE-187: Partial String Comparison

The product performs a string comparison that only examines a portion of the string before determining whether there is a match.

Kaynak: https://cwe.mitre.org/data/definitions/187.html

## CWE-188: Reliance on Data/Memory Layout

The product makes invalid assumptions about how protocol data or memory is organized at a lower level.

Kaynak: https://cwe.mitre.org/data/definitions/188.html

## CWE-190: Integer Overflow or Wraparound

The product performs a calculation that can produce an integer overflow or wraparound when the logic assumes that the resulting value will always be larger than the original value. This occurs when an integer value is incremented to a value that is too large to store in the associated representation. When this occurs, the value may become a very small or negative number.

Kaynak: https://cwe.mitre.org/data/definitions/190.html

## CWE-191: Integer Underflow (Wrap or Wraparound)

The product subtracts one value from another, such that the result is less than the minimum allowable integer value, which produces a value that is not equal to the correct result.

Kaynak: https://cwe.mitre.org/data/definitions/191.html

## CWE-192: Integer Coercion Error

Integer coercion refers to a set of flaws pertaining to the type casting, extension, or truncation of primitive data types.

Kaynak: https://cwe.mitre.org/data/definitions/192.html

## CWE-193: Off-by-one Error

A product calculates or uses an incorrect maximum or minimum value that is 1 more, or 1 less, than the correct value.

Kaynak: https://cwe.mitre.org/data/definitions/193.html

## CWE-194: Unexpected Sign Extension

The product performs an operation on a number that causes it to be sign extended when it is transformed into a larger data type.

Kaynak: https://cwe.mitre.org/data/definitions/194.html

## CWE-195: Signed to Unsigned Conversion Error

The product uses a signed primitive and performs a cast to an unsigned primitive, which can produce an unexpected value if the value of the signed primitive can not be represented using an unsigned primitive.

Kaynak: https://cwe.mitre.org/data/definitions/195.html

## CWE-196: Unsigned to Signed Conversion Error

The product uses an unsigned primitive and performs a cast to a signed primitive, which can produce an unexpected value if the value of the unsigned primitive can not be represented using a signed primitive.

Kaynak: https://cwe.mitre.org/data/definitions/196.html

## CWE-197: Numeric Truncation Error

Truncation errors occur when a primitive is cast to a primitive of a smaller size and data is lost in the conversion.

Kaynak: https://cwe.mitre.org/data/definitions/197.html

## CWE-198: Use of Incorrect Byte Ordering

The product receives input from an upstream component, but it does not account for byte ordering (e.g. big-endian and little-endian) when processing the input, causing an incorrect number or value to be used.

Kaynak: https://cwe.mitre.org/data/definitions/198.html

## CWE-200: Exposure of Sensitive Information to an Unauthorized Actor

The product exposes sensitive information to an actor that is not explicitly authorized to have access to that information.

Kaynak: https://cwe.mitre.org/data/definitions/200.html

## CWE-201: Insertion of Sensitive Information Into Sent Data

The code transmits data to another actor, but a portion of the data includes sensitive information that should not be accessible to that actor.

Kaynak: https://cwe.mitre.org/data/definitions/201.html

## CWE-202: Exposure of Sensitive Information Through Data Queries

When trying to keep information confidential, an attacker can often infer some of the information by using statistics.

Kaynak: https://cwe.mitre.org/data/definitions/202.html

## CWE-203: Observable Discrepancy

The product behaves differently or sends different responses under different circumstances in a way that is observable to an unauthorized actor.

Kaynak: https://cwe.mitre.org/data/definitions/203.html

## CWE-204: Observable Response Discrepancy

The product provides different responses to incoming requests in a way that reveals internal state information to an unauthorized actor outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/204.html

## CWE-205: Observable Behavioral Discrepancy

The product's behaviors indicate important differences that may be observed by unauthorized actors in a way that reveals (1) its internal state or decision process, or (2) differences from other products with equivalent functionality.

Kaynak: https://cwe.mitre.org/data/definitions/205.html

## CWE-206: Observable Internal Behavioral Discrepancy

The product performs multiple behaviors that are combined to produce a single result, but the individual behaviors are observable separately in a way that allows attackers to reveal internal state or internal decision points.

Kaynak: https://cwe.mitre.org/data/definitions/206.html

## CWE-207: Observable Behavioral Discrepancy With Equivalent Products

The product operates in an environment in which its existence or specific identity should not be known, but it behaves differently than other products with equivalent functionality, in a way that is observable to an attacker.

Kaynak: https://cwe.mitre.org/data/definitions/207.html

## CWE-208: Observable Timing Discrepancy

Two separate operations in a product require different amounts of time to complete, in a way that is observable to an actor and reveals security-relevant information about the state of the product, such as whether a particular operation was successful or not.

Kaynak: https://cwe.mitre.org/data/definitions/208.html

## CWE-209: Generation of Error Message Containing Sensitive Information

The product generates an error message that includes sensitive information about its environment, users, or associated data.

Kaynak: https://cwe.mitre.org/data/definitions/209.html

## CWE-210: Self-generated Error Message Containing Sensitive Information

The product identifies an error condition and creates its own diagnostic or error messages that contain sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/210.html

## CWE-211: Externally-Generated Error Message Containing Sensitive Information

The product performs an operation that triggers an external diagnostic or error message that is not directly generated or controlled by the product, such as an error generated by the programming language interpreter that a software application uses. The error can contain sensitive system information.

Kaynak: https://cwe.mitre.org/data/definitions/211.html

## CWE-212: Improper Removal of Sensitive Information Before Storage or Transfer

The product stores, transfers, or shares a resource that contains sensitive information, but it does not properly remove that information before the product makes the resource available to unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/212.html

## CWE-213: Exposure of Sensitive Information Due to Incompatible Policies

The product's intended functionality exposes information to certain actors in accordance with the developer's security policy, but this information is regarded as sensitive according to the intended security policies of other stakeholders such as the product's administrator, users, or others whose information is being processed.

Kaynak: https://cwe.mitre.org/data/definitions/213.html

## CWE-214: Invocation of Process Using Visible Sensitive Information

A process is invoked with sensitive command-line arguments, environment variables, or other elements that can be seen by other processes on the operating system.

Kaynak: https://cwe.mitre.org/data/definitions/214.html

## CWE-215: Insertion of Sensitive Information Into Debugging Code

The product inserts sensitive information into debugging code.

Kaynak: https://cwe.mitre.org/data/definitions/215.html

## CWE-219: Storage of File with Sensitive Data Under Web Root

The product stores sensitive data under the web document root with insufficient access control, which might make it accessible to untrusted parties.

Kaynak: https://cwe.mitre.org/data/definitions/219.html

## CWE-220: Storage of File With Sensitive Data Under FTP Root

The product stores sensitive data under the FTP server root with insufficient access control, which might make it accessible to untrusted parties.

Kaynak: https://cwe.mitre.org/data/definitions/220.html

## CWE-221: Information Loss or Omission

The product does not record, or improperly records, security-relevant information that leads to an incorrect decision or hampers later analysis.

Kaynak: https://cwe.mitre.org/data/definitions/221.html

## CWE-222: Truncation of Security-relevant Information

The product truncates the display, recording, or processing of security-relevant information in a way that can obscure the source or nature of an attack.

Kaynak: https://cwe.mitre.org/data/definitions/222.html

## CWE-223: Omission of Security-relevant Information

The product does not record or display information that would be important for identifying the source or nature of an attack, or determining if an action is safe.

Kaynak: https://cwe.mitre.org/data/definitions/223.html

## CWE-224: Obscured Security-relevant Information by Alternate Name

The product records security-relevant information according to an alternate name of the affected entity, instead of the canonical name.

Kaynak: https://cwe.mitre.org/data/definitions/224.html

## CWE-226: Sensitive Information in Resource Not Removed Before Reuse

The product releases a resource such as memory or a file so that it can be made available for reuse, but it does not clear or "zeroize" the information contained in the resource before the product performs a critical state transition or makes the resource available for reuse by other entities.

Kaynak: https://cwe.mitre.org/data/definitions/226.html

## CWE-228: Improper Handling of Syntactically Invalid Structure

The product does not handle or incorrectly handles input that is not syntactically well-formed with respect to the associated specification.

Kaynak: https://cwe.mitre.org/data/definitions/228.html

## CWE-229: Improper Handling of Values

The product does not properly handle when the expected number of values for parameters, fields, or arguments is not provided in input, or if those values are undefined.

Kaynak: https://cwe.mitre.org/data/definitions/229.html

## CWE-230: Improper Handling of Missing Values

The product does not handle or incorrectly handles when a parameter, field, or argument name is specified, but the associated value is missing, i.e. it is empty, blank, or null.

Kaynak: https://cwe.mitre.org/data/definitions/230.html

## CWE-231: Improper Handling of Extra Values

The product does not handle or incorrectly handles when more values are provided than expected.

Kaynak: https://cwe.mitre.org/data/definitions/231.html

## CWE-232: Improper Handling of Undefined Values

The product does not handle or incorrectly handles when a value is not defined or supported for the associated parameter, field, or argument name.

Kaynak: https://cwe.mitre.org/data/definitions/232.html

## CWE-233: Improper Handling of Parameters

The product does not properly handle when the expected number of parameters, fields, or arguments is not provided in input, or if those parameters are undefined.

Kaynak: https://cwe.mitre.org/data/definitions/233.html

## CWE-234: Failure to Handle Missing Parameter

If too few arguments are sent to a function, the function will still pop the expected number of arguments from the stack. Potentially, a variable number of arguments could be exhausted in a function as well.

Kaynak: https://cwe.mitre.org/data/definitions/234.html

## CWE-235: Improper Handling of Extra Parameters

The product does not handle or incorrectly handles when the number of parameters, fields, or arguments with the same name exceeds the expected amount.

Kaynak: https://cwe.mitre.org/data/definitions/235.html

## CWE-236: Improper Handling of Undefined Parameters

The product does not handle or incorrectly handles when a particular parameter, field, or argument name is not defined or supported by the product.

Kaynak: https://cwe.mitre.org/data/definitions/236.html

## CWE-237: Improper Handling of Structural Elements

The product does not handle or incorrectly handles inputs that are related to complex structures.

Kaynak: https://cwe.mitre.org/data/definitions/237.html

## CWE-238: Improper Handling of Incomplete Structural Elements

The product does not handle or incorrectly handles when a particular structural element is not completely specified.

Kaynak: https://cwe.mitre.org/data/definitions/238.html

## CWE-239: Failure to Handle Incomplete Element

The product does not properly handle when a particular element is not completely specified.

Kaynak: https://cwe.mitre.org/data/definitions/239.html

## CWE-240: Improper Handling of Inconsistent Structural Elements

The product does not handle or incorrectly handles when two or more structural elements should be consistent, but are not.

Kaynak: https://cwe.mitre.org/data/definitions/240.html

## CWE-241: Improper Handling of Unexpected Data Type

The product does not handle or incorrectly handles when a particular element is not the expected type, e.g. it expects a digit (0-9) but is provided with a letter (A-Z).

Kaynak: https://cwe.mitre.org/data/definitions/241.html

## CWE-242: Use of Inherently Dangerous Function

The product calls a function that can never be guaranteed to work safely, regardless of how it is used.

Kaynak: https://cwe.mitre.org/data/definitions/242.html

## CWE-243: Creation of chroot Jail Without Changing Working Directory

The product uses the chroot() system call to create a jail, but it does not change the working directory afterward.

Kaynak: https://cwe.mitre.org/data/definitions/243.html

## CWE-244: Improper Clearing of Heap Memory Before Release

The product uses realloc() to resize buffers that contain sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/244.html

## CWE-245: J2EE Bad Practices: Direct Management of Connections

The J2EE application directly manages connections, instead of using the container's connection management facilities.

Kaynak: https://cwe.mitre.org/data/definitions/245.html

## CWE-246: J2EE Bad Practices: Direct Use of Sockets

The J2EE application directly uses sockets instead of using framework method calls.

Kaynak: https://cwe.mitre.org/data/definitions/246.html

## CWE-248: Uncaught Exception

An exception is thrown from a function, but it is not caught.

Kaynak: https://cwe.mitre.org/data/definitions/248.html

## CWE-250: Execution with Unnecessary Privileges

The product performs an operation at a privilege level that is higher than the minimum level required, which creates new weaknesses or amplifies the consequences of other weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/250.html

## CWE-252: Unchecked Return Value

The product does not check the return value from a method or function.

Kaynak: https://cwe.mitre.org/data/definitions/252.html

## CWE-253: Incorrect Check of Function Return Value

The product incorrectly checks a return value from a function, which prevents it from detecting errors or exceptional conditions.

Kaynak: https://cwe.mitre.org/data/definitions/253.html

## CWE-256: Plaintext Storage of a Password

The product stores a password in plaintext within resources such as memory or files.

Kaynak: https://cwe.mitre.org/data/definitions/256.html

## CWE-257: Storing Passwords in a Recoverable Format

The storage of passwords in a recoverable format makes them subject to password reuse attacks by malicious users. In fact, it should be noted that recoverable encrypted passwords provide no significant benefit over plaintext passwords since they are subject not only to reuse by malicious attackers but also by malicious insiders. If a system administrator can recover a password directly, or use a brute force search on the available information, the administrator can use the password on other accounts.

Kaynak: https://cwe.mitre.org/data/definitions/257.html

## CWE-258: Empty Password in Configuration File

Using an empty string as a password is insecure.

Kaynak: https://cwe.mitre.org/data/definitions/258.html

## CWE-259: Use of Hard-coded Password

The product contains a hard-coded password, which it uses for its own inbound authentication or for outbound authentication to external components.

Kaynak: https://cwe.mitre.org/data/definitions/259.html

## CWE-260: Password in Configuration File

The product stores a password in a configuration file that might be accessible to actors who do not know the password.

Kaynak: https://cwe.mitre.org/data/definitions/260.html

## CWE-261: Weak Encoding for Password

The product uses a weak or trivial encoding for a password.

Kaynak: https://cwe.mitre.org/data/definitions/261.html

## CWE-262: Not Using Password Aging

The product does not have a mechanism in place for managing password aging.

Kaynak: https://cwe.mitre.org/data/definitions/262.html

## CWE-263: Password Aging with Long Expiration

The product supports password aging, but the expiration period is too long.

Kaynak: https://cwe.mitre.org/data/definitions/263.html

## CWE-266: Incorrect Privilege Assignment

A product incorrectly assigns a privilege to a particular actor, creating an unintended sphere of control for that actor.

Kaynak: https://cwe.mitre.org/data/definitions/266.html

## CWE-267: Privilege Defined With Unsafe Actions

A particular privilege, role, capability, or right can be used to perform unsafe actions that were not intended, even when it is assigned to the correct entity.

Kaynak: https://cwe.mitre.org/data/definitions/267.html

## CWE-268: Privilege Chaining

Two distinct privileges, roles, capabilities, or rights can be combined in a way that allows an entity to perform unsafe actions that would not be allowed without that combination.

Kaynak: https://cwe.mitre.org/data/definitions/268.html

## CWE-269: Improper Privilege Management

The product does not properly assign, modify, track, or check privileges for an actor, creating an unintended sphere of control for that actor.

Kaynak: https://cwe.mitre.org/data/definitions/269.html

## CWE-270: Privilege Context Switching Error

The product does not properly manage privileges while it is switching between different contexts that have different privileges or spheres of control.

Kaynak: https://cwe.mitre.org/data/definitions/270.html

## CWE-271: Privilege Dropping / Lowering Errors

The product does not drop privileges before passing control of a resource to an actor that does not have those privileges.

Kaynak: https://cwe.mitre.org/data/definitions/271.html

## CWE-272: Least Privilege Violation

The elevated privilege level required to perform operations such as chroot() should be dropped immediately after the operation is performed.

Kaynak: https://cwe.mitre.org/data/definitions/272.html

## CWE-273: Improper Check for Dropped Privileges

The product attempts to drop privileges but does not check or incorrectly checks to see if the drop succeeded.

Kaynak: https://cwe.mitre.org/data/definitions/273.html

## CWE-274: Improper Handling of Insufficient Privileges

The product does not handle or incorrectly handles when it has insufficient privileges to perform an operation.

Kaynak: https://cwe.mitre.org/data/definitions/274.html

## CWE-276: Incorrect Default Permissions

During installation, installed file permissions are set to allow anyone to modify those files.

Kaynak: https://cwe.mitre.org/data/definitions/276.html

## CWE-277: Insecure Inherited Permissions

A product defines a set of insecure permissions that are inherited by objects that are created by the program.

Kaynak: https://cwe.mitre.org/data/definitions/277.html

## CWE-278: Insecure Preserved Inherited Permissions

A product inherits a set of insecure permissions for an object, e.g. when copying from an archive file, without user awareness or involvement.

Kaynak: https://cwe.mitre.org/data/definitions/278.html

## CWE-279: Incorrect Execution-Assigned Permissions

While it is executing, the product sets the permissions of an object in a way that violates the intended permissions that have been specified by the user.

Kaynak: https://cwe.mitre.org/data/definitions/279.html

## CWE-280: Improper Handling of Insufficient Permissions or Privileges

The product does not handle or incorrectly handles when it has insufficient privileges to access resources or functionality as specified by their permissions. This may cause it to follow unexpected code paths that may leave the product in an invalid state.

Kaynak: https://cwe.mitre.org/data/definitions/280.html

## CWE-281: Improper Preservation of Permissions

The product does not preserve permissions or incorrectly preserves permissions when copying, restoring, or sharing objects, which can cause them to have less restrictive permissions than intended.

Kaynak: https://cwe.mitre.org/data/definitions/281.html

## CWE-282: Improper Ownership Management

The product assigns the wrong ownership, or does not properly verify the ownership, of an object or resource.

Kaynak: https://cwe.mitre.org/data/definitions/282.html

## CWE-283: Unverified Ownership

The product does not properly verify that a critical resource is owned by the proper entity.

Kaynak: https://cwe.mitre.org/data/definitions/283.html

## CWE-284: Improper Access Control

The product does not restrict or incorrectly restricts access to a resource from an unauthorized actor.

Kaynak: https://cwe.mitre.org/data/definitions/284.html

## CWE-285: Improper Authorization

The product does not perform or incorrectly performs an authorization check when an actor attempts to access a resource or perform an action.

Kaynak: https://cwe.mitre.org/data/definitions/285.html

## CWE-286: Incorrect User Management

The product does not properly manage a user within its environment.

Kaynak: https://cwe.mitre.org/data/definitions/286.html

## CWE-287: Improper Authentication

When an actor claims to have a given identity, the product does not prove or insufficiently proves that the claim is correct.

Kaynak: https://cwe.mitre.org/data/definitions/287.html

## CWE-288: Authentication Bypass Using an Alternate Path or Channel

The product requires authentication, but the product has an alternate path or channel that does not require authentication.

Kaynak: https://cwe.mitre.org/data/definitions/288.html

## CWE-289: Authentication Bypass by Alternate Name

The product performs authentication based on the name of a resource being accessed, or the name of the actor performing the access, but it does not properly check all possible names for that resource or actor.

Kaynak: https://cwe.mitre.org/data/definitions/289.html

## CWE-290: Authentication Bypass by Spoofing

This attack-focused weakness is caused by incorrectly implemented authentication schemes that are subject to spoofing attacks.

Kaynak: https://cwe.mitre.org/data/definitions/290.html

## CWE-291: Reliance on IP Address for Authentication

The product uses an IP address for authentication.

Kaynak: https://cwe.mitre.org/data/definitions/291.html

## CWE-293: Using Referer Field for Authentication

The referer field in HTTP requests can be easily modified and, as such, is not a valid means of message integrity checking.

Kaynak: https://cwe.mitre.org/data/definitions/293.html

## CWE-294: Authentication Bypass by Capture-replay

A capture-replay flaw exists when the design of the product makes it possible for a malicious user to sniff network traffic and bypass authentication by replaying it to the server in question to the same effect as the original message (or with minor changes).

Kaynak: https://cwe.mitre.org/data/definitions/294.html

## CWE-295: Improper Certificate Validation

The product does not validate, or incorrectly validates, a certificate.

Kaynak: https://cwe.mitre.org/data/definitions/295.html

## CWE-296: Improper Following of a Certificate's Chain of Trust

The product does not follow, or incorrectly follows, the chain of trust for a certificate back to a trusted root certificate.

Kaynak: https://cwe.mitre.org/data/definitions/296.html

## CWE-297: Improper Validation of Certificate with Host Mismatch

The product communicates with a host that provides a certificate, but the product does not properly ensure that the certificate is actually associated with that host.

Kaynak: https://cwe.mitre.org/data/definitions/297.html

## CWE-298: Improper Validation of Certificate Expiration

A certificate expiration is not validated or is incorrectly validated.

Kaynak: https://cwe.mitre.org/data/definitions/298.html

## CWE-299: Improper Check for Certificate Revocation

The product does not check or incorrectly checks the revocation status of a certificate.

Kaynak: https://cwe.mitre.org/data/definitions/299.html

## CWE-300: Channel Accessible by Non-Endpoint

The product does not adequately verify the identity of actors at both ends of a communication channel, or does not adequately ensure the integrity of the channel, in a way that allows the channel to be accessed or influenced by an actor that is not an endpoint.

Kaynak: https://cwe.mitre.org/data/definitions/300.html

## CWE-301: Reflection Attack in an Authentication Protocol

Simple authentication protocols are subject to reflection attacks if a malicious user can use the target machine to impersonate a trusted user.

Kaynak: https://cwe.mitre.org/data/definitions/301.html

## CWE-302: Authentication Bypass by Assumed-Immutable Data

The authentication scheme or implementation uses key data elements that are assumed to be immutable, but can be controlled or modified by the attacker.

Kaynak: https://cwe.mitre.org/data/definitions/302.html

## CWE-303: Incorrect Implementation of Authentication Algorithm

The requirements for the product dictate the use of an established authentication algorithm, but the implementation of the algorithm is incorrect.

Kaynak: https://cwe.mitre.org/data/definitions/303.html

## CWE-304: Missing Critical Step in Authentication

The product implements an authentication technique, but it skips a step that weakens the technique.

Kaynak: https://cwe.mitre.org/data/definitions/304.html

## CWE-305: Authentication Bypass by Primary Weakness

The authentication algorithm is sound, but the implemented mechanism can be bypassed as the result of a separate weakness that is primary to the authentication error.

Kaynak: https://cwe.mitre.org/data/definitions/305.html

## CWE-306: Missing Authentication for Critical Functionality

The product does not perform any authentication for functionality that requires a provable user identity or consumes a significant amount of resources.

Kaynak: https://cwe.mitre.org/data/definitions/306.html

## CWE-307: Improper Restriction of Excessive Authentication Attempts

The product does not implement sufficient measures to prevent multiple failed authentication attempts within a short time frame.

Kaynak: https://cwe.mitre.org/data/definitions/307.html

## CWE-308: Use of Single-factor Authentication

The product uses an authentication algorithm that uses a single factor (e.g., a password) in a security context that should require more than one factor.

Kaynak: https://cwe.mitre.org/data/definitions/308.html

## CWE-309: Use of Password System for Primary Authentication

The use of password systems as the primary means of authentication may be subject to several flaws or shortcomings, each reducing the effectiveness of the mechanism.

Kaynak: https://cwe.mitre.org/data/definitions/309.html

## CWE-311: Missing Encryption of Sensitive Data

The product does not encrypt sensitive or critical information before storage or transmission.

Kaynak: https://cwe.mitre.org/data/definitions/311.html

## CWE-312: Cleartext Storage of Sensitive Information

The product stores sensitive information in cleartext within a resource that might be accessible to another control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/312.html

## CWE-313: Cleartext Storage in a File or on Disk

The product stores sensitive information in cleartext in a file, or on disk.

Kaynak: https://cwe.mitre.org/data/definitions/313.html

## CWE-314: Cleartext Storage in the Registry

The product stores sensitive information in cleartext in the registry.

Kaynak: https://cwe.mitre.org/data/definitions/314.html

## CWE-315: Cleartext Storage of Sensitive Information in a Cookie

The product stores sensitive information in cleartext in a cookie.

Kaynak: https://cwe.mitre.org/data/definitions/315.html

## CWE-316: Cleartext Storage of Sensitive Information in Memory

The product stores sensitive information in cleartext in memory.

Kaynak: https://cwe.mitre.org/data/definitions/316.html

## CWE-317: Cleartext Storage of Sensitive Information in GUI

The product stores sensitive information in cleartext within the GUI.

Kaynak: https://cwe.mitre.org/data/definitions/317.html

## CWE-318: Cleartext Storage of Sensitive Information in Executable

The product stores sensitive information in cleartext in an executable.

Kaynak: https://cwe.mitre.org/data/definitions/318.html

## CWE-319: Cleartext Transmission of Sensitive Information

The product transmits sensitive or security-critical data in cleartext in a communication channel that can be sniffed by unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/319.html

## CWE-321: Use of Hard-coded Cryptographic Key

The product uses a hard-coded, unchangeable cryptographic key.

Kaynak: https://cwe.mitre.org/data/definitions/321.html

## CWE-322: Key Exchange without Entity Authentication

The product performs a key exchange with an actor without verifying the identity of that actor.

Kaynak: https://cwe.mitre.org/data/definitions/322.html

## CWE-323: Reusing a Nonce, Key Pair in Encryption

Nonces should be used for the present occasion and only once.

Kaynak: https://cwe.mitre.org/data/definitions/323.html

## CWE-324: Use of a Key Past its Expiration Date

The product uses a cryptographic key past its expiration date.

Kaynak: https://cwe.mitre.org/data/definitions/324.html

## CWE-325: Missing Cryptographic Step

The product does not implement a required step in a cryptographic algorithm, resulting in weaker encryption than advertised by the algorithm.

Kaynak: https://cwe.mitre.org/data/definitions/325.html

## CWE-326: Inadequate Encryption Strength

The product stores or transmits sensitive data using an encryption scheme that is theoretically sound, but is not strong enough for the level of protection required.

Kaynak: https://cwe.mitre.org/data/definitions/326.html

## CWE-327: Use of a Broken or Risky Cryptographic Algorithm

The product uses a broken or risky cryptographic algorithm or protocol.

Kaynak: https://cwe.mitre.org/data/definitions/327.html

## CWE-328: Use of Weak Hash

The product uses an algorithm that produces a digest (output value) that does not meet security expectations for a hash function that allows an adversary to reasonably determine the original input (preimage attack), find another input that can produce the same hash (2nd preimage attack), or find multiple inputs that evaluate to the same hash (birthday attack).

Kaynak: https://cwe.mitre.org/data/definitions/328.html

## CWE-329: Generation of Predictable IV with CBC Mode

The product generates and uses a predictable initialization Vector (IV) with Cipher Block Chaining (CBC) Mode, which causes algorithms to be susceptible to dictionary attacks when they are encrypted under the same key.

Kaynak: https://cwe.mitre.org/data/definitions/329.html

## CWE-330: Use of Insufficiently Random Values

The product uses insufficiently random numbers or values in a security context that depends on unpredictable numbers.

Kaynak: https://cwe.mitre.org/data/definitions/330.html

## CWE-331: Insufficient Entropy

The product uses an algorithm or scheme that produces insufficient entropy, leaving patterns or clusters of values that are more likely to occur than others.

Kaynak: https://cwe.mitre.org/data/definitions/331.html

## CWE-332: Insufficient Entropy in PRNG

The lack of entropy available for, or used by, a Pseudo-Random Number Generator (PRNG) can be a stability and security threat.

Kaynak: https://cwe.mitre.org/data/definitions/332.html

## CWE-333: Improper Handling of Insufficient Entropy in TRNG

True random number generators (TRNG) generally have a limited source of entropy and therefore can fail or block.

Kaynak: https://cwe.mitre.org/data/definitions/333.html

## CWE-334: Small Space of Random Values

The number of possible random values is smaller than needed by the product, making it more susceptible to brute force attacks.

Kaynak: https://cwe.mitre.org/data/definitions/334.html

## CWE-335: Incorrect Usage of Seeds in Pseudo-Random Number Generator (PRNG)

The product uses a Pseudo-Random Number Generator (PRNG) but does not correctly manage seeds.

Kaynak: https://cwe.mitre.org/data/definitions/335.html

## CWE-336: Same Seed in Pseudo-Random Number Generator (PRNG)

The product uses a Pseudo-Random Number Generator (PRNG) that uses the same seed each time the product is initialized.

Kaynak: https://cwe.mitre.org/data/definitions/336.html

## CWE-337: Predictable Seed in Pseudo-Random Number Generator (PRNG)

A Pseudo-Random Number Generator (PRNG) is initialized from a predictable seed, such as the process ID or system time.

Kaynak: https://cwe.mitre.org/data/definitions/337.html

## CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)

The product uses a Pseudo-Random Number Generator (PRNG) in a security context, but the PRNG's algorithm is not cryptographically strong.

Kaynak: https://cwe.mitre.org/data/definitions/338.html

## CWE-339: Small Seed Space in PRNG

A Pseudo-Random Number Generator (PRNG) uses a relatively small seed space, which makes it more susceptible to brute force attacks.

Kaynak: https://cwe.mitre.org/data/definitions/339.html

## CWE-340: Generation of Predictable Numbers or Identifiers

The product uses a scheme that generates numbers or identifiers that are more predictable than required.

Kaynak: https://cwe.mitre.org/data/definitions/340.html

## CWE-341: Predictable from Observable State

A number or object is predictable based on observations that the attacker can make about the state of the system or network, such as time, process ID, etc.

Kaynak: https://cwe.mitre.org/data/definitions/341.html

## CWE-342: Predictable Exact Value from Previous Values

An exact value or random number can be precisely predicted by observing previous values.

Kaynak: https://cwe.mitre.org/data/definitions/342.html

## CWE-343: Predictable Value Range from Previous Values

The product's random number generator produces a series of values which, when observed, can be used to infer a relatively small range of possibilities for the next value that could be generated.

Kaynak: https://cwe.mitre.org/data/definitions/343.html

## CWE-344: Use of Invariant Value in Dynamically Changing Context

The product uses a constant value, name, or reference, but this value can (or should) vary across different environments.

Kaynak: https://cwe.mitre.org/data/definitions/344.html

## CWE-345: Insufficient Verification of Data Authenticity

The product does not sufficiently verify the origin or authenticity of data, in a way that causes it to accept invalid data.

Kaynak: https://cwe.mitre.org/data/definitions/345.html

## CWE-346: Origin Validation Error

The product does not properly verify that the source of data or communication is valid.

Kaynak: https://cwe.mitre.org/data/definitions/346.html

## CWE-347: Improper Verification of Cryptographic Signature

The product does not verify, or incorrectly verifies, the cryptographic signature for data.

Kaynak: https://cwe.mitre.org/data/definitions/347.html

## CWE-348: Use of Less Trusted Source

The product has two different sources of the same data or information, but it uses the source that has less support for verification, is less trusted, or is less resistant to attack.

Kaynak: https://cwe.mitre.org/data/definitions/348.html

## CWE-349: Acceptance of Extraneous Untrusted Data With Trusted Data

The product, when processing trusted data, accepts any untrusted data that is also included with the trusted data, treating the untrusted data as if it were trusted.

Kaynak: https://cwe.mitre.org/data/definitions/349.html

## CWE-350: Reliance on Reverse DNS Resolution for a Security-Critical Action

The product performs reverse DNS resolution on an IP address to obtain the hostname and make a security decision, but it does not properly ensure that the IP address is truly associated with the hostname.

Kaynak: https://cwe.mitre.org/data/definitions/350.html

## CWE-351: Insufficient Type Distinction

The product does not properly distinguish between different types of elements in a way that leads to insecure behavior.

Kaynak: https://cwe.mitre.org/data/definitions/351.html

## CWE-352: Cross-Site Request Forgery

The web application does not, or cannot, sufficiently verify whether a request was intentionally provided by the user who sent the request, which could have originated from an unauthorized actor.

Kaynak: https://cwe.mitre.org/data/definitions/352.html

## CWE-353: Missing Support for Integrity Check

The product uses a transmission protocol that does not include a mechanism for verifying the integrity of the data during transmission, such as a checksum.

Kaynak: https://cwe.mitre.org/data/definitions/353.html

## CWE-354: Improper Validation of Integrity Check Value

The product does not validate or incorrectly validates the integrity check values or "checksums" of a message.

Kaynak: https://cwe.mitre.org/data/definitions/354.html

## CWE-356: Missing User Interaction for Potentially Unsafe Action

The product encounters a situation in which some of its behavior is security-critical and should be authorized by a human before progressing, but it does not properly consult with the human user or its proxy (such as UI approval dialogues or pre-set policies) to determine whether it is allowed to perform the potentially dangerous behavior.

Kaynak: https://cwe.mitre.org/data/definitions/356.html

## CWE-357: Insufficient UI Warning of Dangerous Operations

The user interface provides a warning to a user regarding dangerous or sensitive operations, but the warning is not noticeable enough to warrant attention.

Kaynak: https://cwe.mitre.org/data/definitions/357.html

## CWE-358: Improperly Implemented Security Check for Standard

The product does not implement or incorrectly implements one or more security-relevant checks as specified by the design of a standardized algorithm, protocol, or technique.

Kaynak: https://cwe.mitre.org/data/definitions/358.html

## CWE-359: Exposure of Private Personal Information to an Unauthorized Actor

The product does not properly prevent a person's private, personal information from being accessed by actors who either (1) are not explicitly authorized to access the information or (2) do not have the implicit consent of the person about whom the information is collected.

Kaynak: https://cwe.mitre.org/data/definitions/359.html

## CWE-360: Trust of System Event Data

Security based on event locations are insecure and can be spoofed.

Kaynak: https://cwe.mitre.org/data/definitions/360.html

## CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization

The product contains a concurrent code sequence that requires temporary, exclusive access to a shared resource, but a timing window exists in which the shared resource can be modified by another code sequence operating concurrently.

Kaynak: https://cwe.mitre.org/data/definitions/362.html

## CWE-363: Race Condition Enabling Link Following

The product checks the status of a file or directory before accessing it, which produces a race condition in which the file can be replaced with a link before the access is performed, causing the product to access the wrong file.

Kaynak: https://cwe.mitre.org/data/definitions/363.html

## CWE-364: Signal Handler Race Condition

The product uses a signal handler that introduces a race condition.

Kaynak: https://cwe.mitre.org/data/definitions/364.html

## CWE-366: Race Condition within a Thread

If two threads of execution use a resource simultaneously, there exists the possibility that resources may be used while invalid, in turn making the state of execution undefined.

Kaynak: https://cwe.mitre.org/data/definitions/366.html

## CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition

The product checks the state of a resource before using that resource, but the resource's state can change between the check and the use in a way that invalidates the results of the check.

Kaynak: https://cwe.mitre.org/data/definitions/367.html

## CWE-368: Context Switching Race Condition

A product performs a series of non-atomic actions to switch between contexts that cross privilege or other security boundaries, but a race condition allows an attacker to modify or misrepresent the product's behavior during the switch.

Kaynak: https://cwe.mitre.org/data/definitions/368.html

## CWE-369: Divide By Zero

The product divides a value by zero.

Kaynak: https://cwe.mitre.org/data/definitions/369.html

## CWE-370: Missing Check for Certificate Revocation after Initial Check

The product does not check the revocation status of a certificate after its initial revocation check, which can cause the product to perform privileged actions even after the certificate is revoked at a later time.

Kaynak: https://cwe.mitre.org/data/definitions/370.html

## CWE-372: Incomplete Internal State Distinction

The product does not properly determine which state it is in, causing it to assume it is in state X when in fact it is in state Y, causing it to perform incorrect operations in a security-relevant manner.

Kaynak: https://cwe.mitre.org/data/definitions/372.html

## CWE-374: Passing Mutable Objects to an Untrusted Method

The product sends non-cloned mutable data as an argument to a method or function.

Kaynak: https://cwe.mitre.org/data/definitions/374.html

## CWE-375: Returning a Mutable Object to an Untrusted Caller

The code sends non-cloned mutable data as a return value may result in that data being altered or deleted by the calling function.

Kaynak: https://cwe.mitre.org/data/definitions/375.html

## CWE-378: Creation of Temporary File With Insecure Permissions

Opening temporary files without appropriate measures or controls can leave the file, its contents and any function that it impacts vulnerable to attack.

Kaynak: https://cwe.mitre.org/data/definitions/378.html

## CWE-379: Creation of Temporary File in Directory with Insecure Permissions

The product creates a temporary file in a directory whose permissions allow unintended actors to determine the file's existence or otherwise access that file.

Kaynak: https://cwe.mitre.org/data/definitions/379.html

## CWE-382: J2EE Bad Practices: Use of System.exit()

A J2EE application uses System.exit().

Kaynak: https://cwe.mitre.org/data/definitions/382.html

## CWE-383: J2EE Bad Practices: Direct Use of Threads

Thread management in a Web application is forbidden in some circumstances and is always highly error prone.

Kaynak: https://cwe.mitre.org/data/definitions/383.html

## CWE-384: Session Fixation

Authenticating a user, or otherwise establishing a new user session, without invalidating any existing session identifier gives an attacker the opportunity to steal authenticated sessions.

Kaynak: https://cwe.mitre.org/data/definitions/384.html

## CWE-385: Covert Timing Channel

Covert timing channels convey information by modulating some aspect of system behavior over time, so that the program receiving the information can observe system behavior and infer protected information.

Kaynak: https://cwe.mitre.org/data/definitions/385.html

## CWE-386: Symbolic Name not Mapping to Correct Object

A constant symbolic reference to an object is used, even though the reference can resolve to a different object over time.

Kaynak: https://cwe.mitre.org/data/definitions/386.html

## CWE-390: Detection of Error Condition Without Action

The product detects a specific error, but takes no actions to handle the error.

Kaynak: https://cwe.mitre.org/data/definitions/390.html

## CWE-392: Missing Report of Error Condition

The product encounters an error but does not provide a status code or return value to indicate that an error has occurred.

Kaynak: https://cwe.mitre.org/data/definitions/392.html

## CWE-393: Return of Wrong Status Code

A function or operation returns an incorrect return value or status code that does not indicate the true result of execution, causing the product to modify its behavior based on the incorrect result.

Kaynak: https://cwe.mitre.org/data/definitions/393.html

## CWE-394: Unexpected Status Code or Return Value

The product does not properly check when a function or operation returns a value that is legitimate for the function, but is not expected by the product.

Kaynak: https://cwe.mitre.org/data/definitions/394.html

## CWE-395: Use of NullPointerException Catch to Detect NULL Pointer Dereference

Catching NullPointerException should not be used as an alternative to programmatic checks to prevent dereferencing a null pointer.

Kaynak: https://cwe.mitre.org/data/definitions/395.html

## CWE-396: Declaration of Catch for Generic Exception

Catching overly broad exceptions promotes complex error handling code that is more likely to contain security vulnerabilities.

Kaynak: https://cwe.mitre.org/data/definitions/396.html

## CWE-397: Declaration of Throws for Generic Exception

The product throws or raises an overly broad exception that can hide important details and produce inappropriate responses to certain conditions.

Kaynak: https://cwe.mitre.org/data/definitions/397.html

## CWE-400: Uncontrolled Resource Consumption

The product does not properly control the allocation and maintenance of a limited resource.

Kaynak: https://cwe.mitre.org/data/definitions/400.html

## CWE-401: Missing Release of Memory after Effective Lifetime

The product does not sufficiently track and release allocated memory after it has been used, making the memory unavailable for reallocation and reuse.

Kaynak: https://cwe.mitre.org/data/definitions/401.html

## CWE-402: Transmission of Private Resources into a New Sphere

The product makes resources available to untrusted parties when those resources are only intended to be accessed by the product.

Kaynak: https://cwe.mitre.org/data/definitions/402.html

## CWE-403: Exposure of File Descriptor to Unintended Control Sphere

A process does not close sensitive file descriptors before invoking a child process, which allows the child to perform unauthorized I/O operations using those descriptors.

Kaynak: https://cwe.mitre.org/data/definitions/403.html

## CWE-404: Improper Resource Shutdown or Release

The product does not release or incorrectly releases a resource before it is made available for re-use.

Kaynak: https://cwe.mitre.org/data/definitions/404.html

## CWE-405: Asymmetric Resource Consumption (Amplification)

The product does not properly control situations in which an adversary can cause the product to consume or produce excessive resources without requiring the adversary to invest equivalent work or otherwise prove authorization, i.e., the adversary's influence is "asymmetric."

Kaynak: https://cwe.mitre.org/data/definitions/405.html

## CWE-406: Insufficient Control of Network Message Volume (Network Amplification)

The product does not sufficiently monitor or control transmitted network traffic volume, so that an actor can cause the product to transmit more traffic than should be allowed for that actor.

Kaynak: https://cwe.mitre.org/data/definitions/406.html

## CWE-407: Inefficient Algorithmic Complexity

An algorithm in a product has an inefficient worst-case computational complexity that may be detrimental to system performance and can be triggered by an attacker, typically using crafted manipulations that ensure that the worst case is being reached.

Kaynak: https://cwe.mitre.org/data/definitions/407.html

## CWE-408: Incorrect Behavior Order: Early Amplification

The product allows an entity to perform a legitimate but expensive operation before authentication or authorization has taken place.

Kaynak: https://cwe.mitre.org/data/definitions/408.html

## CWE-409: Improper Handling of Highly Compressed Data (Data Amplification)

The product does not handle or incorrectly handles a compressed input with a very high compression ratio that produces a large output.

Kaynak: https://cwe.mitre.org/data/definitions/409.html

## CWE-410: Insufficient Resource Pool

The product's resource pool is not large enough to handle peak demand.

Kaynak: https://cwe.mitre.org/data/definitions/410.html

## CWE-412: Unrestricted Externally Accessible Lock

The product properly checks for the existence of a lock, but the lock can be externally controlled or influenced by an actor that is outside of the intended sphere of control.

Kaynak: https://cwe.mitre.org/data/definitions/412.html

## CWE-413: Improper Resource Locking

The product must have exclusive access to a resource, but it does not lock or does not correctly lock that resource.

Kaynak: https://cwe.mitre.org/data/definitions/413.html

## CWE-414: Missing Lock Check

A product does not check to see if a lock is present before performing sensitive operations on a resource.

Kaynak: https://cwe.mitre.org/data/definitions/414.html

## CWE-415: Double Free

The product calls free() twice on the same memory address.

Kaynak: https://cwe.mitre.org/data/definitions/415.html

## CWE-416: Use After Free

The product reuses or references memory after it has been freed. At some point afterward, the memory may be allocated again and saved in another pointer, while the original pointer references a location somewhere within the new allocation. Any operations using the original pointer are no longer valid because the memory "belongs" to the code that operates on the new pointer.

Kaynak: https://cwe.mitre.org/data/definitions/416.html

## CWE-419: Unprotected Primary Channel

The product uses a primary channel for administration or restricted functionality, but it does not properly protect the channel.

Kaynak: https://cwe.mitre.org/data/definitions/419.html

## CWE-420: Unprotected Alternate Channel

The product protects a primary channel, but it does not use the same level of protection for an alternate channel.

Kaynak: https://cwe.mitre.org/data/definitions/420.html

## CWE-421: Race Condition During Access to Alternate Channel

The product opens an alternate channel to communicate with an authorized user, but the channel is accessible to other actors.

Kaynak: https://cwe.mitre.org/data/definitions/421.html

## CWE-422: Unprotected Windows Messaging Channel

The product does not properly verify the source of a message in the Windows Messaging System while running at elevated privileges, creating an alternate channel through which an attacker can directly send a message to the product.

Kaynak: https://cwe.mitre.org/data/definitions/422.html

## CWE-424: Improper Protection of Alternate Path

The product does not sufficiently protect all possible paths that a user can take to access restricted functionality or resources.

Kaynak: https://cwe.mitre.org/data/definitions/424.html

## CWE-425: Direct Request

The web application does not adequately enforce appropriate authorization on all restricted URLs, scripts, or files.

Kaynak: https://cwe.mitre.org/data/definitions/425.html

## CWE-426: Untrusted Search Path

The product searches for critical resources using an externally-supplied search path that can point to resources that are not under the product's direct control.

Kaynak: https://cwe.mitre.org/data/definitions/426.html

## CWE-427: Uncontrolled Search Path Element

The product uses a fixed or controlled search path to find resources, but one or more locations in that path can be under the control of unintended actors.

Kaynak: https://cwe.mitre.org/data/definitions/427.html

## CWE-428: Unquoted Search Path or Element

The product uses a search path that contains an unquoted element, in which the element contains whitespace or other separators. This can cause the product to access resources in a parent path.

Kaynak: https://cwe.mitre.org/data/definitions/428.html

## CWE-430: Deployment of Wrong Handler

The wrong "handler" is assigned to process an object or request.

Kaynak: https://cwe.mitre.org/data/definitions/430.html

## CWE-431: Missing Handler

A handler is not available or implemented.

Kaynak: https://cwe.mitre.org/data/definitions/431.html

## CWE-432: Dangerous Signal Handler not Disabled During Sensitive Operations

The product uses a signal handler that shares state with other signal handlers, but it does not properly mask or prevent those signal handlers from being invoked while the original signal handler is still running.

Kaynak: https://cwe.mitre.org/data/definitions/432.html

## CWE-433: Unparsed Raw Web Content Delivery

The product stores raw content or supporting code under the web document root with an extension that is not specifically handled by the server.

Kaynak: https://cwe.mitre.org/data/definitions/433.html

## CWE-434: Unrestricted Upload of File with Dangerous Type

The product allows the upload or transfer of dangerous file types that are automatically processed within its environment.

Kaynak: https://cwe.mitre.org/data/definitions/434.html

## CWE-435: Improper Interaction Between Multiple Correctly-Behaving Entities

An interaction error occurs when two entities have correct behavior when running independently of each other, but when they are integrated as components in a larger system or process, they introduce incorrect behaviors that may cause resultant weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/435.html

## CWE-436: Interpretation Conflict

Product A handles inputs or steps differently than Product B, which causes A to perform incorrect actions based on its perception of B's state.

Kaynak: https://cwe.mitre.org/data/definitions/436.html

## CWE-437: Incomplete Model of Endpoint Features

A product acts as an intermediary or monitor between two or more endpoints, but it does not have a complete model of an endpoint's features, behaviors, or state, potentially causing the product to perform incorrect actions based on this incomplete model.

Kaynak: https://cwe.mitre.org/data/definitions/437.html

## CWE-439: Behavioral Change in New Version or Environment

A's behavior or functionality changes with a new version of A, or a new environment, which is not known (or manageable) by B.

Kaynak: https://cwe.mitre.org/data/definitions/439.html

## CWE-440: Expected Behavior Violation

A feature, API, or function does not perform according to its specification.

Kaynak: https://cwe.mitre.org/data/definitions/440.html

## CWE-441: Unintended Proxy or Intermediary

The product receives a request, message, or directive from an upstream component, but the product does not sufficiently preserve the original source of the request before forwarding the request to an external actor that is outside of the product's control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/441.html

## CWE-444: Inconsistent Interpretation of HTTP Requests

The product acts as an intermediary HTTP agent (such as a proxy or firewall) in the data flow between two entities such as a client and server, but it does not interpret malformed HTTP requests or responses in ways that are consistent with how the messages will be processed by those entities that are at the ultimate destination.

Kaynak: https://cwe.mitre.org/data/definitions/444.html

## CWE-446: UI Discrepancy for Security Feature

The user interface does not correctly enable or configure a security feature, but the interface provides feedback that causes the user to believe that the feature is in a secure state.

Kaynak: https://cwe.mitre.org/data/definitions/446.html

## CWE-447: Unimplemented or Unsupported Feature in UI

A UI function for a security feature appears to be supported and gives feedback to the user that suggests that it is supported, but the underlying functionality is not implemented.

Kaynak: https://cwe.mitre.org/data/definitions/447.html

## CWE-448: Obsolete Feature in UI

A UI function is obsolete and the product does not warn the user.

Kaynak: https://cwe.mitre.org/data/definitions/448.html

## CWE-449: The UI Performs the Wrong Action

The UI performs the wrong action with respect to the user's request.

Kaynak: https://cwe.mitre.org/data/definitions/449.html

## CWE-450: Multiple Interpretations of UI Input

The UI has multiple interpretations of user input but does not prompt the user when it selects the less secure interpretation.

Kaynak: https://cwe.mitre.org/data/definitions/450.html

## CWE-451: User Interface (UI) Misrepresentation of Critical Information

The user interface (UI) does not properly represent critical information to the user, allowing the information - or its source - to be obscured or spoofed. This is often a component in phishing attacks.

Kaynak: https://cwe.mitre.org/data/definitions/451.html

## CWE-453: Insecure Default Variable Initialization

The product, by default, initializes an internal variable with an insecure or less secure value than is possible.

Kaynak: https://cwe.mitre.org/data/definitions/453.html

## CWE-454: External Initialization of Trusted Variables or Data Stores

The product initializes critical internal variables or data stores using inputs that can be modified by untrusted actors.

Kaynak: https://cwe.mitre.org/data/definitions/454.html

## CWE-455: Non-exit on Failed Initialization

The product does not exit or otherwise modify its operation when security-relevant errors occur during initialization, such as when a configuration file has a format error or a hardware security module (HSM) cannot be activated, which can cause the product to execute in a less secure fashion than intended by the administrator.

Kaynak: https://cwe.mitre.org/data/definitions/455.html

## CWE-456: Missing Initialization of a Variable

The product does not initialize critical variables.

Kaynak: https://cwe.mitre.org/data/definitions/456.html

## CWE-457: Use of Uninitialized Variable

The code uses a variable that has not been initialized, leading to unpredictable or unintended results.

Kaynak: https://cwe.mitre.org/data/definitions/457.html

## CWE-459: Incomplete Cleanup

The product does not properly "clean up" and remove temporary or supporting resources after they have been used.

Kaynak: https://cwe.mitre.org/data/definitions/459.html

## CWE-460: Improper Cleanup on Thrown Exception

The product does not clean up its state or incorrectly cleans up its state when an exception is thrown.

Kaynak: https://cwe.mitre.org/data/definitions/460.html

## CWE-462: Duplicate Key in Associative List (Alist)

Duplicate keys in associative lists can lead to non-unique keys being mistaken for an error.

Kaynak: https://cwe.mitre.org/data/definitions/462.html

## CWE-463: Deletion of Data Structure Sentinel

The accidental deletion of a data-structure sentinel can cause serious programming logic problems.

Kaynak: https://cwe.mitre.org/data/definitions/463.html

## CWE-464: Addition of Data Structure Sentinel

The accidental addition of a data-structure sentinel can cause serious programming logic problems.

Kaynak: https://cwe.mitre.org/data/definitions/464.html

## CWE-466: Return of Pointer Value Outside of Expected Range

A function can return a pointer to memory that is outside of the buffer that the pointer is expected to reference.

Kaynak: https://cwe.mitre.org/data/definitions/466.html

## CWE-467: Use of sizeof() on a Pointer Type

The code calls sizeof() on a pointer type, when the programmer intended to determine the size of the data that is being pointed to.

Kaynak: https://cwe.mitre.org/data/definitions/467.html

## CWE-468: Incorrect Pointer Scaling

In C and C++, one may often accidentally refer to the wrong memory due to the semantics of when math operations are implicitly scaled.

Kaynak: https://cwe.mitre.org/data/definitions/468.html

## CWE-469: Use of Pointer Subtraction to Determine Size

The product subtracts one pointer from another in order to determine size, but this calculation can be incorrect if the pointers do not exist in the same memory chunk.

Kaynak: https://cwe.mitre.org/data/definitions/469.html

## CWE-470: Use of Externally-Controlled Input to Select Classes or Code

The product uses external input with reflection to select which classes or code to use, but it does not sufficiently prevent the input from selecting improper classes or code.

Kaynak: https://cwe.mitre.org/data/definitions/470.html

## CWE-471: Modification of Assumed-Immutable Data (MAID)

The product does not properly protect an assumed-immutable element from being modified by an attacker.

Kaynak: https://cwe.mitre.org/data/definitions/471.html

## CWE-472: External Control of Assumed-Immutable Web Parameter

The web application does not sufficiently verify inputs that are assumed to be immutable but are actually externally controllable, such as hidden form fields.

Kaynak: https://cwe.mitre.org/data/definitions/472.html

## CWE-473: PHP External Variable Modification

A PHP application does not properly protect against the modification of variables from external sources, such as query parameters or cookies. This can expose the application to numerous weaknesses that would not exist otherwise.

Kaynak: https://cwe.mitre.org/data/definitions/473.html

## CWE-474: Use of Function with Inconsistent Implementations

The code uses a function that has inconsistent implementations across operating systems and versions.

Kaynak: https://cwe.mitre.org/data/definitions/474.html

## CWE-475: Undefined Behavior for Input to API

The behavior of this function is undefined unless its control parameter is set to a specific value.

Kaynak: https://cwe.mitre.org/data/definitions/475.html

## CWE-476: NULL Pointer Dereference

The product dereferences a pointer that it expects to be valid but is NULL.

Kaynak: https://cwe.mitre.org/data/definitions/476.html

## CWE-477: Use of Obsolete Function

The code uses deprecated or obsolete functions, which suggests that the code has not been actively reviewed or maintained.

Kaynak: https://cwe.mitre.org/data/definitions/477.html

## CWE-478: Missing Default Case in Multiple Condition Expression

The code does not have a default case in an expression with multiple conditions, such as a switch statement.

Kaynak: https://cwe.mitre.org/data/definitions/478.html

## CWE-479: Signal Handler Use of a Non-reentrant Function

The product defines a signal handler that calls a non-reentrant function.

Kaynak: https://cwe.mitre.org/data/definitions/479.html

## CWE-480: Use of Incorrect Operator

The product accidentally uses the wrong operator, which changes the logic in security-relevant ways.

Kaynak: https://cwe.mitre.org/data/definitions/480.html

## CWE-481: Assigning instead of Comparing

The code uses an operator for assignment when the intention was to perform a comparison.

Kaynak: https://cwe.mitre.org/data/definitions/481.html

## CWE-482: Comparing instead of Assigning

The code uses an operator for comparison when the intention was to perform an assignment.

Kaynak: https://cwe.mitre.org/data/definitions/482.html

## CWE-483: Incorrect Block Delimitation

The code does not explicitly delimit a block that is intended to contain 2 or more statements.

Kaynak: https://cwe.mitre.org/data/definitions/483.html

## CWE-484: Omitted Break Statement in Switch

The product omits a break statement within a switch or similar construct, causing code associated with multiple conditions to execute. This can cause problems when the programmer only intended to execute code associated with one condition.

Kaynak: https://cwe.mitre.org/data/definitions/484.html

## CWE-486: Comparison of Classes by Name

The product compares classes by name.

Kaynak: https://cwe.mitre.org/data/definitions/486.html

## CWE-487: Reliance on Package-level Scope

Java packages are not inherently closed; therefore, relying on them for code security is not a good practice.

Kaynak: https://cwe.mitre.org/data/definitions/487.html

## CWE-488: Exposure of Data Element to Wrong Session

The product does not sufficiently enforce boundaries between the states of different sessions, causing data to be provided to, or used by, the wrong session.

Kaynak: https://cwe.mitre.org/data/definitions/488.html

## CWE-489: Active Debug Code

The product is released with debugging code still enabled or active.

Kaynak: https://cwe.mitre.org/data/definitions/489.html

## CWE-491: Public cloneable() Method Without Final

A class has a cloneable() method that is not declared final, which allows an object to be created without calling the constructor. This can cause the object to be in an unexpected state.

Kaynak: https://cwe.mitre.org/data/definitions/491.html

## CWE-492: Use of Inner Class Containing Sensitive Data

Inner classes are translated into classes that are accessible at package scope and may expose code that the programmer intended to keep private to attackers.

Kaynak: https://cwe.mitre.org/data/definitions/492.html

## CWE-493: Critical Public Variable Without Final Modifier

The product has a critical public variable that is not final.

Kaynak: https://cwe.mitre.org/data/definitions/493.html

## CWE-494: Download of Code Without Integrity Check

The product downloads source code or an executable from a remote location and executes the code without sufficiently verifying the origin and integrity of the code.

Kaynak: https://cwe.mitre.org/data/definitions/494.html

## CWE-495: Private Data Structure Returned From A Public Method

The product has a method that is declared public, but returns a reference to a private data structure, which could then be modified in unexpected ways.

Kaynak: https://cwe.mitre.org/data/definitions/495.html

## CWE-496: Public Data Assigned to Private Array-Typed Field

Assigning public data to a private array is equivalent to giving public access to the array.

Kaynak: https://cwe.mitre.org/data/definitions/496.html

## CWE-497: Exposure of Sensitive System Information to an Unauthorized Control Sphere

The product does not properly prevent sensitive system-level information from being accessed by unauthorized actors who do not have the same level of access to the underlying system as the product does.

Kaynak: https://cwe.mitre.org/data/definitions/497.html

## CWE-498: Cloneable Class Containing Sensitive Information

The code contains a class with sensitive data, but the class is cloneable. The data can then be accessed by cloning the class.

Kaynak: https://cwe.mitre.org/data/definitions/498.html

## CWE-499: Serializable Class Containing Sensitive Data

The code contains a class with sensitive data, but the class does not explicitly deny serialization.

Kaynak: https://cwe.mitre.org/data/definitions/499.html

## CWE-500: Public Static Field Not Marked Final

An object contains a public static field that is not marked final.

Kaynak: https://cwe.mitre.org/data/definitions/500.html

## CWE-501: Trust Boundary Violation

The product mixes trusted and untrusted data in the same data structure or structured message.

Kaynak: https://cwe.mitre.org/data/definitions/501.html

## CWE-502: Deserialization of Untrusted Data

The product deserializes untrusted data without sufficiently ensuring that the resulting data will be valid.

Kaynak: https://cwe.mitre.org/data/definitions/502.html

## CWE-506: Embedded Malicious Code

The product contains code that appears to be malicious in nature.

Kaynak: https://cwe.mitre.org/data/definitions/506.html

## CWE-507: Trojan Horse

The product appears to contain benign or useful functionality, but it also contains code that is hidden from normal operation that violates the intended security policy of the user or the system administrator.

Kaynak: https://cwe.mitre.org/data/definitions/507.html

## CWE-508: Non-Replicating Malicious Code

Non-replicating malicious code only resides on the target system or product that is attacked; it does not attempt to spread to other systems.

Kaynak: https://cwe.mitre.org/data/definitions/508.html

## CWE-509: Replicating Malicious Code (Virus or Worm)

Replicating malicious code, including viruses and worms, will attempt to attack other systems once it has successfully compromised the target system or the product.

Kaynak: https://cwe.mitre.org/data/definitions/509.html

## CWE-510: Trapdoor

A trapdoor is a hidden piece of code that responds to a special input, allowing its user access to resources without passing through the normal security enforcement mechanism.

Kaynak: https://cwe.mitre.org/data/definitions/510.html

## CWE-511: Logic/Time Bomb

The product contains code that is designed to disrupt the legitimate operation of the product (or its environment) when a certain time passes, or when a certain logical condition is met.

Kaynak: https://cwe.mitre.org/data/definitions/511.html

## CWE-512: Spyware

The product collects personally identifiable information about a human user or the user's activities, but the product accesses this information using other resources besides itself, and it does not require that user's explicit approval or direct input into the product.

Kaynak: https://cwe.mitre.org/data/definitions/512.html

## CWE-514: Covert Channel

A covert channel is a path that can be used to transfer information in a way not intended by the system's designers.

Kaynak: https://cwe.mitre.org/data/definitions/514.html

## CWE-515: Covert Storage Channel

A covert storage channel transfers information through the setting of bits by one program and the reading of those bits by another. What distinguishes this case from that of ordinary operation is that the bits are used to convey encoded information.

Kaynak: https://cwe.mitre.org/data/definitions/515.html

## CWE-520: .NET Misconfiguration: Use of Impersonation

Allowing a .NET application to run at potentially escalated levels of access to the underlying operating and file systems can be dangerous and result in various forms of attacks.

Kaynak: https://cwe.mitre.org/data/definitions/520.html

## CWE-521: Weak Password Requirements

The product does not require that users should have strong passwords.

Kaynak: https://cwe.mitre.org/data/definitions/521.html

## CWE-522: Insufficiently Protected Credentials

The product transmits or stores authentication credentials, but it uses an insecure method that is susceptible to unauthorized interception and/or retrieval.

Kaynak: https://cwe.mitre.org/data/definitions/522.html

## CWE-523: Unprotected Transport of Credentials

Login pages do not use adequate measures to protect the user name and password while they are in transit from the client to the server.

Kaynak: https://cwe.mitre.org/data/definitions/523.html

## CWE-524: Use of Cache Containing Sensitive Information

The code uses a cache that contains sensitive information, but the cache can be read by an actor outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/524.html

## CWE-525: Use of Web Browser Cache Containing Sensitive Information

The web application does not use an appropriate caching policy that specifies the extent to which each web page and associated form fields should be cached.

Kaynak: https://cwe.mitre.org/data/definitions/525.html

## CWE-526: Cleartext Storage of Sensitive Information in an Environment Variable

The product uses an environment variable to store unencrypted sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/526.html

## CWE-527: Exposure of Version-Control Repository to an Unauthorized Control Sphere

The product stores a CVS, git, or other source-control repository in a directory, archive, or other resource that is stored, transferred, or otherwise made accessible to unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/527.html

## CWE-528: Exposure of Core Dump File to an Unauthorized Control Sphere

The product generates a core dump file in a directory, archive, or other resource that is stored, transferred, or otherwise made accessible to unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/528.html

## CWE-529: Exposure of Access Control List Files to an Unauthorized Control Sphere

The product stores access control list files in a directory or other container that is accessible to actors outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/529.html

## CWE-530: Exposure of Backup File to an Unauthorized Control Sphere

A backup file is stored in a directory or archive that is made accessible to unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/530.html

## CWE-531: Inclusion of Sensitive Information in Test Code

Accessible test applications can pose a variety of security risks. Since developers or administrators rarely consider that someone besides themselves would even know about the existence of these applications, it is common for them to contain sensitive information or functions.

Kaynak: https://cwe.mitre.org/data/definitions/531.html

## CWE-532: Insertion of Sensitive Information into Log File

The product writes sensitive information to a log file.

Kaynak: https://cwe.mitre.org/data/definitions/532.html

## CWE-535: Exposure of Information Through Shell Error Message

A command shell error message indicates that there exists an unhandled exception in the web application code. In many cases, an attacker can leverage the conditions that cause these errors in order to gain unauthorized access to the system.

Kaynak: https://cwe.mitre.org/data/definitions/535.html

## CWE-536: Servlet Runtime Error Message Containing Sensitive Information

A servlet error message indicates that there exists an unhandled exception in the web application code and may provide useful information to an attacker.

Kaynak: https://cwe.mitre.org/data/definitions/536.html

## CWE-537: Java Runtime Error Message Containing Sensitive Information

In many cases, an attacker can leverage the conditions that cause unhandled exception errors in order to gain unauthorized access to the system.

Kaynak: https://cwe.mitre.org/data/definitions/537.html

## CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory

The product places sensitive information into files or directories that are accessible to actors who are allowed to have access to the files, but not to the sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/538.html

## CWE-539: Use of Persistent Cookies Containing Sensitive Information

The web application uses persistent cookies, but the cookies contain sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/539.html

## CWE-540: Inclusion of Sensitive Information in Source Code

The product (such as a web server or repository) provides access to source code is not intended to be accessible to users but contains sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/540.html

## CWE-541: Inclusion of Sensitive Information in an Include File

If an include file source is accessible, the file can contain usernames and passwords, as well as sensitive information pertaining to the application and system.

Kaynak: https://cwe.mitre.org/data/definitions/541.html

## CWE-543: Use of Singleton Pattern Without Synchronization in a Multithreaded Context

The product uses the singleton pattern when creating a resource within a multithreaded environment.

Kaynak: https://cwe.mitre.org/data/definitions/543.html

## CWE-544: Missing Standardized Error Handling Mechanism

The product does not use a standardized method for handling errors throughout the code.

Kaynak: https://cwe.mitre.org/data/definitions/544.html

## CWE-546: Suspicious Comment

The code contains comments that suggest the presence of bugs, incomplete functionality, or weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/546.html

## CWE-547: Use of Hard-coded, Security-relevant Constants

The product uses hard-coded constants instead of symbolic names for security-critical values, which increases the likelihood of mistakes during code maintenance or security policy change.

Kaynak: https://cwe.mitre.org/data/definitions/547.html

## CWE-548: Exposure of Information Through Directory Listing

The product inappropriately exposes a directory listing with an index of all the resources located inside of the directory.

Kaynak: https://cwe.mitre.org/data/definitions/548.html

## CWE-549: Missing Password Field Masking

The product does not mask passwords during entry, increasing the potential for attackers to observe and capture passwords.

Kaynak: https://cwe.mitre.org/data/definitions/549.html

## CWE-550: Server-generated Error Message Containing Sensitive Information

Certain conditions, such as network failure, will cause a server error message to be displayed.

Kaynak: https://cwe.mitre.org/data/definitions/550.html

## CWE-551: Incorrect Behavior Order: Authorization Before Parsing and Canonicalization

If a web server does not fully parse requested URLs before it examines them for authorization, it may be possible for an attacker to bypass authorization protection.

Kaynak: https://cwe.mitre.org/data/definitions/551.html

## CWE-552: Files or Directories Accessible to External Parties

The product makes files or directories accessible to unauthorized actors, even though they should not be.

Kaynak: https://cwe.mitre.org/data/definitions/552.html

## CWE-553: Command Shell in Externally Accessible Directory

A possible shell file exists in /cgi-bin/ or other accessible directories. This is extremely dangerous and can be used by an attacker to execute commands on the web server.

Kaynak: https://cwe.mitre.org/data/definitions/553.html

## CWE-554: ASP.NET Misconfiguration: Not Using Input Validation Framework

The ASP.NET application does not use an input validation framework.

Kaynak: https://cwe.mitre.org/data/definitions/554.html

## CWE-555: J2EE Misconfiguration: Plaintext Password in Configuration File

The J2EE application stores a plaintext password in a configuration file.

Kaynak: https://cwe.mitre.org/data/definitions/555.html

## CWE-556: ASP.NET Misconfiguration: Use of Identity Impersonation

Configuring an ASP.NET application to run with impersonated credentials may give the application unnecessary privileges.

Kaynak: https://cwe.mitre.org/data/definitions/556.html

## CWE-558: Use of getlogin() in Multithreaded Application

The product uses the getlogin() function in a multithreaded context, potentially causing it to return incorrect values.

Kaynak: https://cwe.mitre.org/data/definitions/558.html

## CWE-560: Use of umask() with chmod-style Argument

The product calls umask() with an incorrect argument that is specified as if it is an argument to chmod().

Kaynak: https://cwe.mitre.org/data/definitions/560.html

## CWE-561: Dead Code

The product contains dead code, which can never be executed.

Kaynak: https://cwe.mitre.org/data/definitions/561.html

## CWE-562: Return of Stack Variable Address

A function returns the address of a stack variable.

Kaynak: https://cwe.mitre.org/data/definitions/562.html

## CWE-563: Assignment to Variable without Use

The variable's value is assigned but never used, i.e., is a dead store. That is, after the assignment, the variable is either assigned another value or goes out of scope.

Kaynak: https://cwe.mitre.org/data/definitions/563.html

## CWE-564: Use of Hibernate with HQL/SQL Query String Containing External Input

The product uses Hibernate to execute a dynamic HQL or SQL statement, but the statement is built with user-controlled input.

Kaynak: https://cwe.mitre.org/data/definitions/564.html

## CWE-565: Reliance on Cookies without Validation and Integrity Checking

The product relies on the existence or values of cookies when performing security-critical operations, but it does not properly ensure that the setting is valid for the associated user.

Kaynak: https://cwe.mitre.org/data/definitions/565.html

## CWE-566: Authorization Bypass Through User-Controlled SQL Primary Key

The product uses a database table that includes records that should not be accessible to an actor, but it executes a SQL statement with a primary key that can be controlled by that actor.

Kaynak: https://cwe.mitre.org/data/definitions/566.html

## CWE-567: Unsynchronized Access to Shared Data in a Multithreaded Context

The product does not properly synchronize shared data, such as static variables across threads, which can lead to undefined behavior and unpredictable data changes.

Kaynak: https://cwe.mitre.org/data/definitions/567.html

## CWE-568: finalize() Method Without super.finalize()

The product contains a finalize() method that does not call super.finalize().

Kaynak: https://cwe.mitre.org/data/definitions/568.html

## CWE-570: Expression is Always False

The product contains an expression that will always evaluate to false.

Kaynak: https://cwe.mitre.org/data/definitions/570.html

## CWE-571: Expression is Always True

The product contains an expression that will always evaluate to true.

Kaynak: https://cwe.mitre.org/data/definitions/571.html

## CWE-572: Call to Thread run() instead of start()

The product calls a thread's run() method instead of calling start().

Kaynak: https://cwe.mitre.org/data/definitions/572.html

## CWE-573: Improper Following of Specification by Caller

The product does not follow or incorrectly follows the specifications as required by the implementation language, environment, framework, protocol, or platform.

Kaynak: https://cwe.mitre.org/data/definitions/573.html

## CWE-574: EJB Bad Practices: Use of Synchronization Primitives

The product violates the Enterprise JavaBeans (EJB) specification by using thread synchronization primitives.

Kaynak: https://cwe.mitre.org/data/definitions/574.html

## CWE-575: EJB Bad Practices: Use of AWT Swing

The product violates the Enterprise JavaBeans (EJB) specification by using AWT/Swing.

Kaynak: https://cwe.mitre.org/data/definitions/575.html

## CWE-576: EJB Bad Practices: Use of Java I/O

The product violates the Enterprise JavaBeans (EJB) specification by using the java.io package.

Kaynak: https://cwe.mitre.org/data/definitions/576.html

## CWE-577: EJB Bad Practices: Use of Sockets

The product violates the Enterprise JavaBeans (EJB) specification by using sockets.

Kaynak: https://cwe.mitre.org/data/definitions/577.html

## CWE-578: EJB Bad Practices: Use of Class Loader

The product violates the Enterprise JavaBeans (EJB) specification by using the class loader.

Kaynak: https://cwe.mitre.org/data/definitions/578.html

## CWE-579: J2EE Bad Practices: Non-serializable Object Stored in Session

The product stores a non-serializable object as an HttpSession attribute.

Kaynak: https://cwe.mitre.org/data/definitions/579.html

## CWE-580: clone() Method Without super.clone()

The product contains a clone() method that does not call super.clone() to obtain the new object.

Kaynak: https://cwe.mitre.org/data/definitions/580.html

## CWE-581: Object Model Violation: Just One of Equals and Hashcode Defined

The product does not maintain equal hashcodes for equal objects.

Kaynak: https://cwe.mitre.org/data/definitions/581.html

## CWE-582: Array Declared Public, Final, and Static

The product declares an array public, final, and static, which is not sufficient to prevent the array's contents from being modified.

Kaynak: https://cwe.mitre.org/data/definitions/582.html

## CWE-583: finalize() Method Declared Public

The product violates secure coding principles for mobile code by declaring a finalize() method public.

Kaynak: https://cwe.mitre.org/data/definitions/583.html

## CWE-584: Return Inside Finally Block

The code has a return statement inside a finally block.

Kaynak: https://cwe.mitre.org/data/definitions/584.html

## CWE-585: Empty Synchronized Block

The product contains an empty synchronized block.

Kaynak: https://cwe.mitre.org/data/definitions/585.html

## CWE-586: Explicit Call to Finalize()

The product makes an explicit call to the finalize() method from outside the finalizer.

Kaynak: https://cwe.mitre.org/data/definitions/586.html

## CWE-587: Assignment of a Fixed Address to a Pointer

The product sets a pointer to a specific address other than NULL or 0.

Kaynak: https://cwe.mitre.org/data/definitions/587.html

## CWE-588: Attempt to Access Child of a Non-structure Pointer

The product casts a non-structure type to a structure type, then accesses a field within the structure.

Kaynak: https://cwe.mitre.org/data/definitions/588.html

## CWE-589: Call to Non-ubiquitous API

The product uses an API function that does not exist on all versions of the target platform.

Kaynak: https://cwe.mitre.org/data/definitions/589.html

## CWE-590: Free of Memory not on the Heap

The product calls free() on a pointer to memory that was not allocated using associated heap allocation functions such as malloc(), calloc(), or realloc().

Kaynak: https://cwe.mitre.org/data/definitions/590.html

## CWE-591: Sensitive Data Storage in Improperly Locked Memory

The product stores sensitive data in memory that is not locked, or that has been incorrectly locked.

Kaynak: https://cwe.mitre.org/data/definitions/591.html

## CWE-593: Authentication Bypass: OpenSSL CTX Object Modified after SSL Objects are Created

The product modifies the SSL context after connection creation has begun.

Kaynak: https://cwe.mitre.org/data/definitions/593.html

## CWE-594: J2EE Framework: Saving Unserializable Objects to Disk

The J2EE container attempts to write unserializable objects to disk.

Kaynak: https://cwe.mitre.org/data/definitions/594.html

## CWE-595: Comparison of Object References Instead of Object Contents

The product compares object references instead of the contents of the objects themselves, preventing it from detecting equivalent objects.

Kaynak: https://cwe.mitre.org/data/definitions/595.html

## CWE-597: Use of Wrong Operator in String Comparison

The product uses the wrong operator when comparing a string, such as using "==" when the .equals() method should be used instead.

Kaynak: https://cwe.mitre.org/data/definitions/597.html

## CWE-598: Use of HTTP Request With Sensitive Query String

The web application uses an HTTP method to process a request, but the request includes sensitive information in the query string.

Kaynak: https://cwe.mitre.org/data/definitions/598.html

## CWE-599: Missing Validation of OpenSSL Certificate

The product uses OpenSSL and trusts or uses a certificate without using the SSL_get_verify_result() function to ensure that the certificate satisfies all necessary security requirements.

Kaynak: https://cwe.mitre.org/data/definitions/599.html

## CWE-600: Uncaught Exception in Servlet

The Servlet does not catch all exceptions.

Kaynak: https://cwe.mitre.org/data/definitions/600.html

## CWE-601: URL Redirection to Untrusted Site

The web application accepts a user-controlled input that specifies a link to an external site, and uses that link in a redirect.

Kaynak: https://cwe.mitre.org/data/definitions/601.html

## CWE-602: Client-Side Enforcement of Server-Side Security

The product includes a server that relies on the client to implement a protection mechanism that is intended to protect the server.

Kaynak: https://cwe.mitre.org/data/definitions/602.html

## CWE-603: Use of Client-Side Authentication

A client/server product performs authentication within client code but not in server code, allowing server-side authentication to be bypassed via a modified client that omits the authentication check.

Kaynak: https://cwe.mitre.org/data/definitions/603.html

## CWE-605: Multiple Binds to the Same Port

When multiple sockets are allowed to bind to the same port, other services on that port may be stolen or spoofed.

Kaynak: https://cwe.mitre.org/data/definitions/605.html

## CWE-606: Unchecked Input for Loop Condition

The product does not properly check inputs that are used for loop conditions, potentially leading to a denial of service or other consequences because of excessive looping.

Kaynak: https://cwe.mitre.org/data/definitions/606.html

## CWE-607: Public Static Final Field References Mutable Object

A public or protected static final field references a mutable object, which allows the object to be changed by malicious code, or accidentally from another package.

Kaynak: https://cwe.mitre.org/data/definitions/607.html

## CWE-608: Struts: Non-private Field in ActionForm Class

The product uses an ActionForm class that contains a field that has not been declared private.

Kaynak: https://cwe.mitre.org/data/definitions/608.html

## CWE-609: Double-Checked Locking

The product uses double-checked locking to access a resource without the overhead of explicit synchronization, but the locking is insufficient.

Kaynak: https://cwe.mitre.org/data/definitions/609.html

## CWE-610: Externally Controlled Reference to a Resource in Another Sphere

The product uses an externally controlled name or reference that resolves to a resource that is outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/610.html

## CWE-611: Improper Restriction of XML External Entity Reference

The product processes an XML document that can contain XML entities with URIs that resolve to documents outside of the intended sphere of control, causing the product to embed incorrect documents into its output.

Kaynak: https://cwe.mitre.org/data/definitions/611.html

## CWE-612: Improper Authorization of Index Containing Sensitive Information

The product creates a search index of private or sensitive documents, but it does not properly limit index access to actors who are authorized to see the original information.

Kaynak: https://cwe.mitre.org/data/definitions/612.html

## CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute

The Secure attribute for sensitive cookies in HTTPS sessions is not set.

Kaynak: https://cwe.mitre.org/data/definitions/614.html

## CWE-615: Inclusion of Sensitive Information in Source Code Comments

The product's source code includes comments that contain sensitive information, such as filenames related to the application, old links or links that were not meant to be browsed by users, old code fragments, etc.

Kaynak: https://cwe.mitre.org/data/definitions/615.html

## CWE-616: Incomplete Identification of Uploaded File Variables (PHP)

The PHP application uses an old method for processing uploaded files by referencing the four global variables that are set for each file (e.g. $varname, $varname_size, $varname_name, $varname_type).

Kaynak: https://cwe.mitre.org/data/definitions/616.html

## CWE-617: Reachable Assertion

The product contains an assert() or similar statement that can be triggered by an attacker, which leads to an application exit or other behavior that is more severe than necessary.

Kaynak: https://cwe.mitre.org/data/definitions/617.html

## CWE-618: Exposed Unsafe ActiveX Method

An ActiveX control is intended for use in a web browser, but it exposes dangerous methods that perform actions that are outside of the browser's security model (e.g. the zone or domain).

Kaynak: https://cwe.mitre.org/data/definitions/618.html

## CWE-619: Dangling Database Cursor

The product does not close a database cursor properly, leaving the cursor "dangling."

Kaynak: https://cwe.mitre.org/data/definitions/619.html

## CWE-620: Unverified Password Change

When setting a new password for a user, the product does not require knowledge of the original password, or using another form of authentication.

Kaynak: https://cwe.mitre.org/data/definitions/620.html

## CWE-621: Variable Extraction Error

The product uses external input to determine the names of variables into which information is extracted, without verifying that the names of the specified variables are valid.

Kaynak: https://cwe.mitre.org/data/definitions/621.html

## CWE-622: Improper Validation of Function Hook Arguments

The product adds hooks to user-accessible API functions, but it does not properly validate the arguments.

Kaynak: https://cwe.mitre.org/data/definitions/622.html

## CWE-623: Unsafe ActiveX Control Marked Safe For Scripting

The product includes an ActiveX control that is intended for restricted use, but the control has been marked as safe-for-scripting.

Kaynak: https://cwe.mitre.org/data/definitions/623.html

## CWE-624: Executable Regular Expression Error

The product uses a regular expression that either (1) contains an executable component with user-controlled inputs, or (2) allows a user to enable execution by inserting pattern modifiers.

Kaynak: https://cwe.mitre.org/data/definitions/624.html

## CWE-625: Permissive Regular Expression

The product uses a regular expression that does not sufficiently restrict the set of allowed values.

Kaynak: https://cwe.mitre.org/data/definitions/625.html

## CWE-626: Null Byte Interaction Error (Poison Null Byte)

The product does not properly handle null bytes or NUL characters when passing data between different representations or components.

Kaynak: https://cwe.mitre.org/data/definitions/626.html

## CWE-627: Dynamic Variable Evaluation

In a language where the user can influence the name of a variable at runtime, if the variable names are not controlled, an attacker can read or write to arbitrary variables, or access arbitrary functions.

Kaynak: https://cwe.mitre.org/data/definitions/627.html

## CWE-628: Function Call with Incorrectly Specified Arguments

The product calls a function, procedure, or routine with arguments that are not correctly specified.

Kaynak: https://cwe.mitre.org/data/definitions/628.html

## CWE-636: Not Failing Securely

When the product encounters an error condition or failure, its design requires it to fall back to a state that is less secure than other options that are available, such as selecting the weakest encryption algorithm or using the most permissive access control restrictions.

Kaynak: https://cwe.mitre.org/data/definitions/636.html

## CWE-637: Unnecessary Complexity in Protection Mechanism (Not Using 'Economy of Mechanism')

The product uses a more complex mechanism than necessary, which could lead to resultant weaknesses when the mechanism is not correctly understood, modeled, configured, implemented, or used.

Kaynak: https://cwe.mitre.org/data/definitions/637.html

## CWE-638: Not Using Complete Mediation

The product does not perform access checks on a resource every time the resource is accessed by an entity, which can create resultant weaknesses if that entity's rights or privileges change over time.

Kaynak: https://cwe.mitre.org/data/definitions/638.html

## CWE-639: Authorization Bypass Through User-Controlled Key

The system's authorization functionality does not prevent one user from gaining access to another user's data or record by modifying the key value identifying the data.

Kaynak: https://cwe.mitre.org/data/definitions/639.html

## CWE-640: Weak Password Recovery Mechanism for Forgotten Password

The product contains a mechanism for users to recover or change their passwords without knowing the original password, but the mechanism is weak.

Kaynak: https://cwe.mitre.org/data/definitions/640.html

## CWE-641: Improper Restriction of Names for Files and Other Resources

The product constructs the name of a file or other resource using input from an upstream component, but it does not restrict or incorrectly restricts the resulting name.

Kaynak: https://cwe.mitre.org/data/definitions/641.html

## CWE-642: External Control of Critical State Data

The product stores security-critical state information about its users, or the product itself, in a location that is accessible to unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/642.html

## CWE-643: Improper Neutralization of Data within XPath Expressions

The product uses external input to dynamically construct an XPath expression used to retrieve data from an XML database, but it does not neutralize or incorrectly neutralizes that input.

Kaynak: https://cwe.mitre.org/data/definitions/643.html

## CWE-644: Improper Neutralization of HTTP Headers for Scripting Syntax

The product does not neutralize or incorrectly neutralizes web scripting syntax in HTTP headers that can be used by web browser components that can process raw headers, such as Flash.

Kaynak: https://cwe.mitre.org/data/definitions/644.html

## CWE-645: Overly Restrictive Account Lockout Mechanism

The product contains an account lockout protection mechanism, but the mechanism is too restrictive and can be triggered too easily, which allows attackers to deny service to legitimate users by causing their accounts to be locked out.

Kaynak: https://cwe.mitre.org/data/definitions/645.html

## CWE-646: Reliance on File Name or Extension of Externally-Supplied File

The product allows a file to be uploaded, but it relies on the file name or extension of the file to determine the appropriate behaviors.

Kaynak: https://cwe.mitre.org/data/definitions/646.html

## CWE-647: Use of Non-Canonical URL Paths for Authorization Decisions

The product defines policy namespaces and makes authorization decisions based on the assumption that a URL is canonical.

Kaynak: https://cwe.mitre.org/data/definitions/647.html

## CWE-648: Incorrect Use of Privileged APIs

The product does not conform to the API requirements for a function call that requires extra privileges. This could allow attackers to gain privileges by causing the function to be called incorrectly.

Kaynak: https://cwe.mitre.org/data/definitions/648.html

## CWE-649: Reliance on Obfuscation or Encryption of Security-Relevant Inputs without Integrity Checking

The product uses obfuscation or encryption of inputs that should not be mutable by an external actor, but the product does not use integrity checks to detect if those inputs have been modified.

Kaynak: https://cwe.mitre.org/data/definitions/649.html

## CWE-650: Trusting HTTP Permission Methods on the Server Side

The server contains a protection mechanism that assumes that any URI that is accessed using HTTP GET will not cause a state change to the associated resource.

Kaynak: https://cwe.mitre.org/data/definitions/650.html

## CWE-651: Exposure of WSDL File Containing Sensitive Information

The Web services architecture may require exposing a Web Service Definition Language (WSDL) file that contains information on the publicly accessible services and how callers of these services should interact with them (e.g. what parameters they expect and what types they return).

Kaynak: https://cwe.mitre.org/data/definitions/651.html

## CWE-652: Improper Neutralization of Data within XQuery Expressions

The product uses external input to dynamically construct an XQuery expression used to retrieve data from an XML database, but it does not neutralize or incorrectly neutralizes that input.

Kaynak: https://cwe.mitre.org/data/definitions/652.html

## CWE-653: Improper Isolation or Compartmentalization

The product does not properly compartmentalize or isolate functionality, processes, or resources that require different privilege levels, rights, or permissions.

Kaynak: https://cwe.mitre.org/data/definitions/653.html

## CWE-654: Reliance on a Single Factor in a Security Decision

A protection mechanism relies exclusively, or to a large extent, on the evaluation of a single condition or the integrity of a single object or entity in order to make a decision about granting access to restricted resources or functionality.

Kaynak: https://cwe.mitre.org/data/definitions/654.html

## CWE-655: Insufficient Psychological Acceptability

The product has a protection mechanism that is too difficult or inconvenient to use, encouraging non-malicious users to disable or bypass the mechanism, whether by accident or on purpose.

Kaynak: https://cwe.mitre.org/data/definitions/655.html

## CWE-656: Reliance on Security Through Obscurity

The product uses a protection mechanism whose strength depends heavily on its obscurity, such that knowledge of its algorithms or key data is sufficient to defeat the mechanism.

Kaynak: https://cwe.mitre.org/data/definitions/656.html

## CWE-657: Violation of Secure Design Principles

The product violates well-established principles for secure design.

Kaynak: https://cwe.mitre.org/data/definitions/657.html

## CWE-662: Improper Synchronization

The product utilizes multiple threads, processes, components, or systems to allow temporary access to a shared resource that can only be exclusive to one process at a time, but it does not properly synchronize these actions, which might cause simultaneous accesses of this resource by multiple threads or processes.

Kaynak: https://cwe.mitre.org/data/definitions/662.html

## CWE-663: Use of a Non-reentrant Function in a Concurrent Context

The product calls a non-reentrant function in a concurrent context in which a competing code sequence (e.g. thread or signal handler) may have an opportunity to call the same function or otherwise influence its state.

Kaynak: https://cwe.mitre.org/data/definitions/663.html

## CWE-664: Improper Control of a Resource Through its Lifetime

The product does not maintain or incorrectly maintains control over a resource throughout its lifetime of creation, use, and release.

Kaynak: https://cwe.mitre.org/data/definitions/664.html

## CWE-665: Improper Initialization

The product does not initialize or incorrectly initializes a resource.

Kaynak: https://cwe.mitre.org/data/definitions/665.html

## CWE-666: Operation on Resource in Wrong Phase of Lifetime

The product performs an operation on a resource at the wrong phase of the resource's lifecycle, which can lead to unexpected behaviors.

Kaynak: https://cwe.mitre.org/data/definitions/666.html

## CWE-667: Improper Locking

The product does not properly acquire or release a lock on a resource, leading to unexpected resource state changes and behaviors.

Kaynak: https://cwe.mitre.org/data/definitions/667.html

## CWE-668: Exposure of Resource to Wrong Sphere

The product exposes a resource to the wrong control sphere, providing unintended actors with inappropriate access to the resource.

Kaynak: https://cwe.mitre.org/data/definitions/668.html

## CWE-669: Incorrect Resource Transfer Between Spheres

The product does not properly transfer a resource/behavior to another sphere, or improperly imports a resource/behavior from another sphere, in a manner that provides unintended control over that resource.

Kaynak: https://cwe.mitre.org/data/definitions/669.html

## CWE-670: Always-Incorrect Control Flow Implementation

The code contains a control flow path that does not reflect the algorithm that the path is intended to implement, leading to incorrect behavior any time this path is navigated.

Kaynak: https://cwe.mitre.org/data/definitions/670.html

## CWE-671: Lack of Administrator Control over Security

The product uses security features in a way that prevents the product's administrator from tailoring security settings to reflect the environment in which the product is being used.

Kaynak: https://cwe.mitre.org/data/definitions/671.html

## CWE-672: Operation on a Resource after Expiration or Release

The product uses, accesses, or otherwise operates on a resource after that resource has been expired, released, or revoked.

Kaynak: https://cwe.mitre.org/data/definitions/672.html

## CWE-673: External Influence of Sphere Definition

The product does not prevent the definition of control spheres from external actors.

Kaynak: https://cwe.mitre.org/data/definitions/673.html

## CWE-674: Uncontrolled Recursion

The product does not properly control the amount of recursion that takes place, consuming excessive resources, such as allocated memory or the program stack.

Kaynak: https://cwe.mitre.org/data/definitions/674.html

## CWE-675: Multiple Operations on Resource in Single-Operation Context

The product performs the same operation on a resource two or more times, when the operation should only be applied once.

Kaynak: https://cwe.mitre.org/data/definitions/675.html

## CWE-676: Use of Potentially Dangerous Function

The product invokes a potentially dangerous function that could introduce a vulnerability if it is used incorrectly, but the function can also be used safely.

Kaynak: https://cwe.mitre.org/data/definitions/676.html

## CWE-680: Integer Overflow to Buffer Overflow

The product performs a calculation to determine how much memory to allocate, but an integer overflow can occur that causes less memory to be allocated than expected, leading to a buffer overflow.

Kaynak: https://cwe.mitre.org/data/definitions/680.html

## CWE-681: Incorrect Conversion between Numeric Types

When converting from one data type to another, such as long to integer, data can be omitted or translated in a way that produces unexpected values. If the resulting values are used in a sensitive context, then dangerous behaviors may occur.

Kaynak: https://cwe.mitre.org/data/definitions/681.html

## CWE-682: Incorrect Calculation

The product performs a calculation that generates incorrect or unintended results that are later used in security-critical decisions or resource management.

Kaynak: https://cwe.mitre.org/data/definitions/682.html

## CWE-683: Function Call With Incorrect Order of Arguments

The product calls a function, procedure, or routine, but the caller specifies the arguments in an incorrect order.

Kaynak: https://cwe.mitre.org/data/definitions/683.html

## CWE-684: Incorrect Provision of Specified Functionality

The code does not function according to its published specifications, potentially leading to incorrect usage.

Kaynak: https://cwe.mitre.org/data/definitions/684.html

## CWE-685: Function Call With Incorrect Number of Arguments

The product calls a function, procedure, or routine, but the caller specifies too many arguments, or too few arguments, which may lead to undefined behavior and resultant weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/685.html

## CWE-686: Function Call With Incorrect Argument Type

The product calls a function, procedure, or routine, but the caller specifies an argument that is the wrong data type, which may lead to resultant weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/686.html

## CWE-687: Function Call With Incorrectly Specified Argument Value

The product calls a function, procedure, or routine, but the caller specifies an argument that contains the wrong value, which may lead to resultant weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/687.html

## CWE-688: Function Call With Incorrect Variable or Reference as Argument

The product calls a function, procedure, or routine, but the caller specifies the wrong variable or reference as one of the arguments, which may lead to undefined behavior and resultant weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/688.html

## CWE-689: Permission Race Condition During Resource Copy

The product, while copying or cloning a resource, does not set the resource's permissions or access control until the copy is complete, leaving the resource exposed to other spheres while the copy is taking place.

Kaynak: https://cwe.mitre.org/data/definitions/689.html

## CWE-690: Unchecked Return Value to NULL Pointer Dereference

The product does not check for an error after calling a function that can return with a NULL pointer if the function fails, which leads to a resultant NULL pointer dereference.

Kaynak: https://cwe.mitre.org/data/definitions/690.html

## CWE-691: Insufficient Control Flow Management

The code does not sufficiently manage its control flow during execution, creating conditions in which the control flow can be modified in unexpected ways.

Kaynak: https://cwe.mitre.org/data/definitions/691.html

## CWE-692: Incomplete Denylist to Cross-Site Scripting

The product uses a denylist-based protection mechanism to defend against XSS attacks, but the denylist is incomplete.

Kaynak: https://cwe.mitre.org/data/definitions/692.html

## CWE-693: Protection Mechanism Failure

The product does not use or incorrectly uses a protection mechanism that provides sufficient defense against directed attacks against the product.

Kaynak: https://cwe.mitre.org/data/definitions/693.html

## CWE-694: Use of Multiple Resources with Duplicate Identifier

The product uses multiple resources that can have the same identifier, in a context in which unique identifiers are required.

Kaynak: https://cwe.mitre.org/data/definitions/694.html

## CWE-695: Use of Low-Level Functionality

The product uses low-level functionality that is explicitly prohibited by the framework or specification under which the product is supposed to operate.

Kaynak: https://cwe.mitre.org/data/definitions/695.html

## CWE-696: Incorrect Behavior Order

The product performs multiple related behaviors, but the behaviors are performed in the wrong order in ways that may produce resultant weaknesses.

Kaynak: https://cwe.mitre.org/data/definitions/696.html

## CWE-697: Incorrect Comparison

The product compares two entities in a security-relevant context, but the comparison is incorrect.

Kaynak: https://cwe.mitre.org/data/definitions/697.html

## CWE-698: Execution After Redirect (EAR)

The web application sends a redirect to another location, but instead of exiting, it executes additional code.

Kaynak: https://cwe.mitre.org/data/definitions/698.html

## CWE-703: Improper Check or Handling of Exceptional Conditions

The product does not properly anticipate or handle exceptional conditions that rarely occur during normal operation of the product.

Kaynak: https://cwe.mitre.org/data/definitions/703.html

## CWE-704: Incorrect Type Conversion or Cast

The product does not correctly convert an object, resource, or structure from one type to a different type.

Kaynak: https://cwe.mitre.org/data/definitions/704.html

## CWE-705: Incorrect Control Flow Scoping

The product does not properly return control flow to the proper location after it has completed a task or detected an unusual condition.

Kaynak: https://cwe.mitre.org/data/definitions/705.html

## CWE-706: Use of Incorrectly-Resolved Name or Reference

The product uses a name or reference to access a resource, but the name/reference resolves to a resource that is outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/706.html

## CWE-707: Improper Neutralization

The product does not ensure or incorrectly ensures that structured messages or data are well-formed and that certain security properties are met before being used when received from an upstream component, or before being sent to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/707.html

## CWE-708: Incorrect Ownership Assignment

The product assigns an owner to a resource, but the owner is outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/708.html

## CWE-710: Improper Adherence to Coding Standards

The product does not follow certain coding rules for development.

Kaynak: https://cwe.mitre.org/data/definitions/710.html

## CWE-732: Incorrect Permission Assignment for Critical Resource

The product specifies permissions for a security-critical resource in a way that allows that resource to be read or modified by unintended actors.

Kaynak: https://cwe.mitre.org/data/definitions/732.html

## CWE-733: Compiler Optimization Removal or Modification of Security-critical Code

The developer builds a security-critical protection mechanism into the software, but the compiler optimizes the program such that the mechanism is removed or modified.

Kaynak: https://cwe.mitre.org/data/definitions/733.html

## CWE-749: Exposed Dangerous Method or Function

The product provides an Applications Programming Interface (API) or similar interface for interaction with external actors, but the interface includes a dangerous method or function that is not properly restricted.

Kaynak: https://cwe.mitre.org/data/definitions/749.html

## CWE-754: Improper Check for Unusual or Exceptional Conditions

The product does not check or incorrectly checks for unusual or exceptional conditions that are not expected to occur frequently during day to day operation of the product.

Kaynak: https://cwe.mitre.org/data/definitions/754.html

## CWE-755: Improper Handling of Exceptional Conditions

The product does not handle or incorrectly handles an exceptional condition.

Kaynak: https://cwe.mitre.org/data/definitions/755.html

## CWE-756: Missing Custom Error Page

The product does not return custom error pages to the user, possibly exposing sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/756.html

## CWE-757: Selection of Less-Secure Algorithm During Negotiation

A protocol or its implementation supports interaction between multiple actors and allows those actors to negotiate which algorithm should be used in a protection mechanism such as encryption or authentication, but it does not select the strongest algorithm that is available to both parties.

Kaynak: https://cwe.mitre.org/data/definitions/757.html

## CWE-758: Reliance on Undefined, Unspecified, or Implementation-Defined Behavior

The product uses an API function, data structure, or other entity in a way that relies on properties that are not always guaranteed to hold for that entity.

Kaynak: https://cwe.mitre.org/data/definitions/758.html

## CWE-759: Use of a One-Way Hash without a Salt

The product uses a one-way cryptographic hash against an input that should not be reversible, such as a password, but the product does not also use a salt as part of the input.

Kaynak: https://cwe.mitre.org/data/definitions/759.html

## CWE-760: Use of a One-Way Hash with a Predictable Salt

The product uses a one-way cryptographic hash against an input that should not be reversible, such as a password, but the product uses a predictable salt as part of the input.

Kaynak: https://cwe.mitre.org/data/definitions/760.html

## CWE-761: Free of Pointer not at Start of Buffer

The product calls free() on a pointer to a memory resource that was allocated on the heap, but the pointer is not at the start of the buffer.

Kaynak: https://cwe.mitre.org/data/definitions/761.html

## CWE-762: Mismatched Memory Management Routines

The product attempts to return a memory resource to the system, but it calls a release function that is not compatible with the function that was originally used to allocate that resource.

Kaynak: https://cwe.mitre.org/data/definitions/762.html

## CWE-763: Release of Invalid Pointer or Reference

The product attempts to return a memory resource to the system, but it calls the wrong release function or calls the appropriate release function incorrectly.

Kaynak: https://cwe.mitre.org/data/definitions/763.html

## CWE-764: Multiple Locks of a Critical Resource

The product locks a critical resource more times than intended, leading to an unexpected state in the system.

Kaynak: https://cwe.mitre.org/data/definitions/764.html

## CWE-765: Multiple Unlocks of a Critical Resource

The product unlocks a critical resource more times than intended, leading to an unexpected state in the system.

Kaynak: https://cwe.mitre.org/data/definitions/765.html

## CWE-766: Critical Data Element Declared Public

The product declares a critical variable, field, or member to be public when intended security policy requires it to be private.

Kaynak: https://cwe.mitre.org/data/definitions/766.html

## CWE-767: Access to Critical Private Variable via Public Method

The product defines a public method that reads or modifies a private variable.

Kaynak: https://cwe.mitre.org/data/definitions/767.html

## CWE-768: Incorrect Short Circuit Evaluation

The product contains a conditional statement with multiple logical expressions in which one of the non-leading expressions may produce side effects.

Kaynak: https://cwe.mitre.org/data/definitions/768.html

## CWE-770: Allocation of Resources Without Limits or Throttling

The product allocates a reusable resource or group of resources on behalf of an actor without imposing any intended restrictions on the size or number of resources that can be allocated.

Kaynak: https://cwe.mitre.org/data/definitions/770.html

## CWE-771: Missing Reference to Active Allocated Resource

The product does not properly maintain a reference to a resource that has been allocated, which prevents the resource from being reclaimed.

Kaynak: https://cwe.mitre.org/data/definitions/771.html

## CWE-772: Missing Release of Resource after Effective Lifetime

The product does not release a resource after its effective lifetime has ended, i.e., after the resource is no longer needed.

Kaynak: https://cwe.mitre.org/data/definitions/772.html

## CWE-773: Missing Reference to Active File Descriptor or Handle

The product does not properly maintain references to a file descriptor or handle, which prevents that file descriptor/handle from being reclaimed.

Kaynak: https://cwe.mitre.org/data/definitions/773.html

## CWE-774: Allocation of File Descriptors or Handles Without Limits or Throttling

The product allocates file descriptors or handles on behalf of an actor without imposing any restrictions on how many descriptors can be allocated, in violation of the intended security policy for that actor.

Kaynak: https://cwe.mitre.org/data/definitions/774.html

## CWE-775: Missing Release of File Descriptor or Handle after Effective Lifetime

The product does not release a file descriptor or handle after its effective lifetime has ended, i.e., after the file descriptor/handle is no longer needed.

Kaynak: https://cwe.mitre.org/data/definitions/775.html

## CWE-776: Improper Restriction of Recursive Entity References in DTDs

The product uses XML documents and allows their structure to be defined with a Document Type Definition (DTD), but it does not properly control the number of recursive definitions of entities.

Kaynak: https://cwe.mitre.org/data/definitions/776.html

## CWE-777: Regular Expression without Anchors

The product uses a regular expression to perform neutralization, but the regular expression omits one or more anchors that may allow malicious or malformed data to slip through.

Kaynak: https://cwe.mitre.org/data/definitions/777.html

## CWE-778: Insufficient Logging

When a security-critical event occurs, the product either does not record the event or omits important details about the event when logging it.

Kaynak: https://cwe.mitre.org/data/definitions/778.html

## CWE-779: Logging of Excessive Data

The product logs too much information, making log files hard to process and possibly hindering recovery efforts or forensic analysis after an attack.

Kaynak: https://cwe.mitre.org/data/definitions/779.html

## CWE-780: Use of RSA Algorithm without OAEP

The product uses the RSA algorithm but does not incorporate Optimal Asymmetric Encryption Padding (OAEP).

Kaynak: https://cwe.mitre.org/data/definitions/780.html

## CWE-781: Improper Address Validation in IOCTL with METHOD_NEITHER I/O Control Code

The product defines an IOCTL that uses METHOD_NEITHER for I/O, but it does not validate or incorrectly validates the addresses that are provided.

Kaynak: https://cwe.mitre.org/data/definitions/781.html

## CWE-782: Exposed IOCTL with Insufficient Access Control

The product implements an IOCTL with functionality that should be restricted, but it does not properly enforce access control for the IOCTL.

Kaynak: https://cwe.mitre.org/data/definitions/782.html

## CWE-783: Operator Precedence Logic Error

The product uses an expression in which operator precedence causes incorrect logic to be used.

Kaynak: https://cwe.mitre.org/data/definitions/783.html

## CWE-784: Reliance on Cookies without Validation and Integrity Checking in a Security Decision

The product uses a protection mechanism that relies on the existence or values of a cookie, but it does not properly ensure that the cookie is valid for the associated user.

Kaynak: https://cwe.mitre.org/data/definitions/784.html

## CWE-785: Use of Path Manipulation Function without Maximum-sized Buffer

The product invokes a function for normalizing paths or file names, but it provides an output buffer that is smaller than the maximum possible size, such as PATH_MAX.

Kaynak: https://cwe.mitre.org/data/definitions/785.html

## CWE-786: Access of Memory Location Before Start of Buffer

The product reads or writes to a buffer using an index or pointer that references a memory location prior to the beginning of the buffer.

Kaynak: https://cwe.mitre.org/data/definitions/786.html

## CWE-787: Out-of-bounds Write

The product writes data past the end, or before the beginning, of the intended buffer.

Kaynak: https://cwe.mitre.org/data/definitions/787.html

## CWE-788: Access of Memory Location After End of Buffer

The product reads or writes to a buffer using an index or pointer that references a memory location after the end of the buffer.

Kaynak: https://cwe.mitre.org/data/definitions/788.html

## CWE-789: Memory Allocation with Excessive Size Value

The product allocates memory based on an untrusted, large size value, but it does not ensure that the size is within expected limits, allowing arbitrary amounts of memory to be allocated.

Kaynak: https://cwe.mitre.org/data/definitions/789.html

## CWE-790: Improper Filtering of Special Elements

The product receives data from an upstream component, but it does not filter or incorrectly filters special elements before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/790.html

## CWE-791: Incomplete Filtering of Special Elements

The product receives data from an upstream component, but it does not completely filter special elements before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/791.html

## CWE-792: Incomplete Filtering of One or More Instances of Special Elements

The product receives data from an upstream component, but does not completely filter one or more instances of special elements before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/792.html

## CWE-793: Only Filtering One Instance of a Special Element

The product receives data from an upstream component, but only filters a single instance of a special element before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/793.html

## CWE-794: Incomplete Filtering of Multiple Instances of Special Elements

The product receives data from an upstream component, but it does not filter all instances of a special element before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/794.html

## CWE-795: Only Filtering Special Elements at a Specified Location

The product receives data from an upstream component, but only accounts for special elements at a specified location, thereby missing remaining special elements that may exist before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/795.html

## CWE-796: Only Filtering Special Elements Relative to a Marker

The product receives data from an upstream component, but only accounts for special elements positioned relative to a marker (e.g. "at the beginning/end of a string; the second argument"), thereby missing remaining special elements that may exist before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/796.html

## CWE-797: Only Filtering Special Elements at an Absolute Position

The product receives data from an upstream component, but only accounts for special elements at an absolute position (e.g. "byte number 10"), thereby missing remaining special elements that may exist before sending it to a downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/797.html

## CWE-798: Use of Hard-coded Credentials

The product contains hard-coded credentials, such as a password or cryptographic key.

Kaynak: https://cwe.mitre.org/data/definitions/798.html

## CWE-799: Improper Control of Interaction Frequency

The product does not properly limit the number or frequency of interactions that it has with an actor, such as the number of incoming requests.

Kaynak: https://cwe.mitre.org/data/definitions/799.html

## CWE-804: Guessable CAPTCHA

The product uses a CAPTCHA challenge, but the challenge can be guessed or automatically recognized by a non-human actor.

Kaynak: https://cwe.mitre.org/data/definitions/804.html

## CWE-805: Buffer Access with Incorrect Length Value

The product uses a sequential operation to read or write a buffer, but it uses an incorrect length value that causes it to access memory that is outside of the bounds of the buffer.

Kaynak: https://cwe.mitre.org/data/definitions/805.html

## CWE-806: Buffer Access Using Size of Source Buffer

The product uses the size of a source buffer when reading from or writing to a destination buffer, which may cause it to access memory that is outside of the bounds of the buffer.

Kaynak: https://cwe.mitre.org/data/definitions/806.html

## CWE-807: Reliance on Untrusted Inputs in a Security Decision

The product uses a protection mechanism that relies on the existence or values of an input, but the input can be modified by an untrusted actor in a way that bypasses the protection mechanism.

Kaynak: https://cwe.mitre.org/data/definitions/807.html

## CWE-820: Missing Synchronization

The product utilizes a shared resource in a concurrent manner but does not attempt to synchronize access to the resource.

Kaynak: https://cwe.mitre.org/data/definitions/820.html

## CWE-821: Incorrect Synchronization

The product utilizes a shared resource in a concurrent manner, but it does not correctly synchronize access to the resource.

Kaynak: https://cwe.mitre.org/data/definitions/821.html

## CWE-822: Untrusted Pointer Dereference

The product obtains a value from an untrusted source, converts this value to a pointer, and dereferences the resulting pointer.

Kaynak: https://cwe.mitre.org/data/definitions/822.html

## CWE-823: Use of Out-of-range Pointer Offset

The product performs pointer arithmetic on a valid pointer, but it uses an offset that can point outside of the intended range of valid memory locations for the resulting pointer.

Kaynak: https://cwe.mitre.org/data/definitions/823.html

## CWE-824: Access of Uninitialized Pointer

The product accesses or uses a pointer that has not been initialized.

Kaynak: https://cwe.mitre.org/data/definitions/824.html

## CWE-825: Expired Pointer Dereference

The product dereferences a pointer that contains a location for memory that was previously valid, but is no longer valid.

Kaynak: https://cwe.mitre.org/data/definitions/825.html

## CWE-826: Premature Release of Resource During Expected Lifetime

The product releases a resource that is still intended to be used by itself or another actor.

Kaynak: https://cwe.mitre.org/data/definitions/826.html

## CWE-827: Improper Control of Document Type Definition

The product does not restrict a reference to a Document Type Definition (DTD) to the intended control sphere. This might allow attackers to reference arbitrary DTDs, possibly causing the product to expose files, consume excessive system resources, or execute arbitrary http requests on behalf of the attacker.

Kaynak: https://cwe.mitre.org/data/definitions/827.html

## CWE-828: Signal Handler with Functionality that is not Asynchronous-Safe

The product defines a signal handler that contains code sequences that are not asynchronous-safe, i.e., the functionality is not reentrant, or it can be interrupted.

Kaynak: https://cwe.mitre.org/data/definitions/828.html

## CWE-829: Inclusion of Functionality from Untrusted Control Sphere

The product imports, requires, or includes executable functionality (such as a library) from a source that is outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/829.html

## CWE-830: Inclusion of Web Functionality from an Untrusted Source

The product includes web functionality (such as a web widget) from another domain in a way that causes the functionality to operate within the domain of the product, potentially granting total access and control of the product to the untrusted source.

Kaynak: https://cwe.mitre.org/data/definitions/830.html

## CWE-831: Signal Handler Function Associated with Multiple Signals

The product defines a function that is used as a handler for more than one signal.

Kaynak: https://cwe.mitre.org/data/definitions/831.html

## CWE-832: Unlock of a Resource that is not Locked

The product attempts to unlock a resource that is not locked.

Kaynak: https://cwe.mitre.org/data/definitions/832.html

## CWE-833: Deadlock

The product contains multiple threads or executable segments that are waiting for each other to release a necessary lock, resulting in deadlock.

Kaynak: https://cwe.mitre.org/data/definitions/833.html

## CWE-834: Excessive Iteration

The product performs an iteration or loop without sufficiently limiting the number of times that the loop is executed.

Kaynak: https://cwe.mitre.org/data/definitions/834.html

## CWE-835: Loop with Unreachable Exit Condition

The product contains an iteration or loop with an exit condition that cannot be reached, i.e., an infinite loop.

Kaynak: https://cwe.mitre.org/data/definitions/835.html

## CWE-836: Use of Password Hash Instead of Password for Authentication

The product includes a client that computes a hash of a password and sends the hash to another component, which compares the supplied hash to the hash obtained from a data store of password hashes.

Kaynak: https://cwe.mitre.org/data/definitions/836.html

## CWE-837: Improper Enforcement of a Single, Unique Action

The product requires that an actor should only be able to perform an action once, or to have only one unique action, but the product does not enforce or incorrectly enforces this restriction.

Kaynak: https://cwe.mitre.org/data/definitions/837.html

## CWE-838: Inappropriate Encoding for Output Context

The product uses or specifies an encoding when generating output to a downstream component, but the specified encoding is not the same as the encoding that is expected by the downstream component.

Kaynak: https://cwe.mitre.org/data/definitions/838.html

## CWE-839: Numeric Range Comparison Without Minimum Check

The product checks a value to ensure that it is less than or equal to a maximum, but it does not also verify that the value is greater than or equal to the minimum.

Kaynak: https://cwe.mitre.org/data/definitions/839.html

## CWE-841: Improper Enforcement of Behavioral Workflow

The product supports a session in which more than one behavior must be performed by an actor, but it does not properly ensure that the actor performs the behaviors in the required sequence or timeframe.

Kaynak: https://cwe.mitre.org/data/definitions/841.html

## CWE-842: Placement of User into Incorrect Group

The product or the administrator places a user into an incorrect group.

Kaynak: https://cwe.mitre.org/data/definitions/842.html

## CWE-843: Access of Resource Using Incompatible Type

The product allocates or initializes a resource such as a pointer, object, or variable using one type, but it later accesses that resource using a type that is incompatible with the original type.

Kaynak: https://cwe.mitre.org/data/definitions/843.html

## CWE-862: Missing Authorization

The product does not perform an authorization check when an actor attempts to access a resource or perform an action.

Kaynak: https://cwe.mitre.org/data/definitions/862.html

## CWE-863: Incorrect Authorization

The product performs an authorization check when an actor attempts to access a resource or perform an action, but it does not correctly perform the check.

Kaynak: https://cwe.mitre.org/data/definitions/863.html

## CWE-908: Use of Uninitialized Resource

The product uses or accesses a resource that has not been initialized.

Kaynak: https://cwe.mitre.org/data/definitions/908.html

## CWE-909: Missing Initialization of Resource

The product does not initialize a critical resource.

Kaynak: https://cwe.mitre.org/data/definitions/909.html

## CWE-910: Use of Expired File Descriptor

The product uses or accesses a file descriptor after it has been closed.

Kaynak: https://cwe.mitre.org/data/definitions/910.html

## CWE-911: Improper Update of Reference Count

The product uses a reference count to manage a resource, but it does not update or incorrectly updates the reference count.

Kaynak: https://cwe.mitre.org/data/definitions/911.html

## CWE-912: Hidden Functionality

The product contains functionality that is not documented, not part of the specification, and not accessible through an interface or command sequence that is obvious to the product's users or administrators.

Kaynak: https://cwe.mitre.org/data/definitions/912.html

## CWE-913: Improper Control of Dynamically-Managed Code Resources

The product does not properly restrict reading from or writing to dynamically-managed code resources such as variables, objects, classes, attributes, functions, or executable instructions or statements.

Kaynak: https://cwe.mitre.org/data/definitions/913.html

## CWE-914: Improper Control of Dynamically-Identified Variables

The product does not properly restrict reading from or writing to dynamically-identified variables.

Kaynak: https://cwe.mitre.org/data/definitions/914.html

## CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes

The product receives input from an upstream component that specifies multiple attributes, properties, or fields that are to be initialized or updated in an object, but it does not properly control which attributes can be modified.

Kaynak: https://cwe.mitre.org/data/definitions/915.html

## CWE-916: Use of Password Hash With Insufficient Computational Effort

The product generates a hash for a password, but it uses a scheme that does not provide a sufficient level of computational effort that would make password cracking attacks infeasible or expensive.

Kaynak: https://cwe.mitre.org/data/definitions/916.html

## CWE-917: Improper Neutralization of Special Elements used in an Expression Language Statement

The product constructs all or part of an expression language (EL) statement in a framework such as a Java Server Page (JSP) using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended EL statement before it is executed.

Kaynak: https://cwe.mitre.org/data/definitions/917.html

## CWE-918: Server-Side Request Forgery

The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but it does not sufficiently ensure that the request is being sent to the expected destination.

Kaynak: https://cwe.mitre.org/data/definitions/918.html

## CWE-920: Improper Restriction of Power Consumption

The product operates in an environment in which power is a limited resource that cannot be automatically replenished - or has financial restrictions - but the product does not properly restrict the amount of power that its operation consumes.

Kaynak: https://cwe.mitre.org/data/definitions/920.html

## CWE-921: Storage of Sensitive Data in a Mechanism without Access Control

The product stores sensitive information in a file system or device that does not have built-in access control.

Kaynak: https://cwe.mitre.org/data/definitions/921.html

## CWE-922: Insecure Storage of Sensitive Information

The product stores sensitive information without properly limiting read or write access by unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/922.html

## CWE-923: Improper Restriction of Communication Channel to Intended Endpoints

The product establishes a communication channel to (or from) an endpoint for privileged or protected operations, but it does not properly ensure that it is communicating with the correct endpoint.

Kaynak: https://cwe.mitre.org/data/definitions/923.html

## CWE-924: Improper Enforcement of Message Integrity During Transmission in a Communication Channel

The product establishes a communication channel with an endpoint and receives a message from that endpoint, but it does not sufficiently ensure that the message was not modified during transmission.

Kaynak: https://cwe.mitre.org/data/definitions/924.html

## CWE-925: Improper Verification of Intent by Broadcast Receiver

The Android application uses a Broadcast Receiver that receives an Intent but does not properly verify that the Intent came from an authorized source.

Kaynak: https://cwe.mitre.org/data/definitions/925.html

## CWE-926: Improper Export of Android Application Components

The Android application exports a component for use by other applications, but does not properly restrict which applications can launch the component or access the data it contains.

Kaynak: https://cwe.mitre.org/data/definitions/926.html

## CWE-927: Use of Implicit Intent for Sensitive Communication

The Android application uses an implicit intent for transmitting sensitive data to other applications.

Kaynak: https://cwe.mitre.org/data/definitions/927.html

## CWE-939: Improper Authorization in Handler for Custom URL Scheme

The product uses a handler for a custom URL scheme, but it does not properly restrict which actors can invoke the handler using the scheme.

Kaynak: https://cwe.mitre.org/data/definitions/939.html

## CWE-940: Improper Verification of Source of a Communication Channel

The product establishes a communication channel to handle an incoming request that has been initiated by an actor, but it does not properly verify that the request is coming from the expected origin.

Kaynak: https://cwe.mitre.org/data/definitions/940.html

## CWE-941: Incorrectly Specified Destination in a Communication Channel

The product creates a communication channel to initiate an outgoing request to an actor, but it does not correctly specify the intended destination for that actor.

Kaynak: https://cwe.mitre.org/data/definitions/941.html

## CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains

The product uses a web-client protection mechanism such as a Content Security Policy (CSP) or cross-domain policy file, but the policy includes untrusted domains with which the web client is allowed to communicate.

Kaynak: https://cwe.mitre.org/data/definitions/942.html

## CWE-943: Improper Neutralization of Special Elements in Data Query Logic

The product generates a query intended to access or manipulate data in a data store such as a database, but it does not neutralize or incorrectly neutralizes special elements that can modify the intended logic of the query.

Kaynak: https://cwe.mitre.org/data/definitions/943.html

## CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag

The product uses a cookie to store sensitive information, but the cookie is not marked with the HttpOnly flag.

Kaynak: https://cwe.mitre.org/data/definitions/1004.html

## CWE-1007: Insufficient Visual Distinction of Homoglyphs Presented to User

The product displays information or identifiers to a user, but the display mechanism does not make it easy for the user to distinguish between visually similar or identical glyphs (homoglyphs), which may cause the user to misinterpret a glyph and perform an unintended, insecure action.

Kaynak: https://cwe.mitre.org/data/definitions/1007.html

## CWE-1021: Improper Restriction of Rendered UI Layers or Frames

The web application does not restrict or incorrectly restricts frame objects or UI layers that belong to another application or domain.

Kaynak: https://cwe.mitre.org/data/definitions/1021.html

## CWE-1022: Use of Web Link to Untrusted Target with window.opener Access

The web application produces links to untrusted external sites outside of its sphere of control, but it does not properly prevent the external site from modifying security-critical properties of the window.opener object, such as the location property.

Kaynak: https://cwe.mitre.org/data/definitions/1022.html

## CWE-1023: Incomplete Comparison with Missing Factors

The product performs a comparison between entities that must consider multiple factors or characteristics of each entity, but the comparison does not include one or more of these factors.

Kaynak: https://cwe.mitre.org/data/definitions/1023.html

## CWE-1024: Comparison of Incompatible Types

The product performs a comparison between two entities, but the entities are of different, incompatible types that cannot be guaranteed to provide correct results when they are directly compared.

Kaynak: https://cwe.mitre.org/data/definitions/1024.html

## CWE-1025: Comparison Using Wrong Factors

The code performs a comparison between two entities, but the comparison examines the wrong factors or characteristics of the entities.

Kaynak: https://cwe.mitre.org/data/definitions/1025.html

## CWE-1037: Processor Optimization Removal or Modification of Security-critical Code

The developer builds a security-critical protection mechanism into the software, but the processor optimizes the execution of the program such that the mechanism is removed or modified.

Kaynak: https://cwe.mitre.org/data/definitions/1037.html

## CWE-1038: Insecure Automated Optimizations

The product uses a mechanism that automatically optimizes code, e.g. to improve a characteristic such as performance, but the optimizations can have an unintended side effect that might violate an intended security assumption.

Kaynak: https://cwe.mitre.org/data/definitions/1038.html

## CWE-1039: Inadequate Detection or Handling of Adversarial Input Perturbations in Automated Recognition Mechanism

The product uses an automated mechanism such as machine learning to recognize complex data inputs (e.g. image or audio) as a particular concept or category, but it does not properly detect or handle inputs that have been modified or constructed in a way that causes the mechanism to detect a different, incorrect concept.

Kaynak: https://cwe.mitre.org/data/definitions/1039.html

## CWE-1041: Use of Redundant Code

The product has multiple functions, methods, procedures, macros, etc. that contain the same code, i.e., the code has been copied or duplicated.

Kaynak: https://cwe.mitre.org/data/definitions/1041.html

## CWE-1042: Static Member Data Element outside of a Singleton Class Element

The code contains a member element that is declared as static (but not final), in which its parent class element is not a singleton class - that is, a class element that can be used only once in the 'to' association of a Create action.

Kaynak: https://cwe.mitre.org/data/definitions/1042.html

## CWE-1043: Data Element Aggregating an Excessively Large Number of Non-Primitive Elements

The product uses a data element that has an excessively large number of sub-elements with non-primitive data types such as structures or aggregated objects.

Kaynak: https://cwe.mitre.org/data/definitions/1043.html

## CWE-1044: Architecture with Number of Horizontal Layers Outside of Expected Range

The product's architecture contains too many - or too few - horizontal layers.

Kaynak: https://cwe.mitre.org/data/definitions/1044.html

## CWE-1045: Parent Class with a Virtual Destructor and a Child Class without a Virtual Destructor

A parent class has a virtual destructor method, but the parent has a child class that does not have a virtual destructor.

Kaynak: https://cwe.mitre.org/data/definitions/1045.html

## CWE-1046: Creation of Immutable Text Using String Concatenation

The product creates an immutable text string using string concatenation operations.

Kaynak: https://cwe.mitre.org/data/definitions/1046.html

## CWE-1047: Modules with Circular Dependencies

The product contains modules in which one module has references that cycle back to itself, i.e., there are circular dependencies.

Kaynak: https://cwe.mitre.org/data/definitions/1047.html

## CWE-1048: Invokable Control Element with Large Number of Outward Calls

The code contains callable control elements that contain an excessively large number of references to other application objects external to the context of the callable, i.e. a Fan-Out value that is excessively large.

Kaynak: https://cwe.mitre.org/data/definitions/1048.html

## CWE-1049: Excessive Data Query Operations in a Large Data Table

The product performs a data query with a large number of joins and sub-queries on a large data table.

Kaynak: https://cwe.mitre.org/data/definitions/1049.html

## CWE-1050: Excessive Platform Resource Consumption within a Loop

The product has a loop body or loop condition that contains a control element that directly or indirectly consumes platform resources, e.g. messaging, sessions, locks, or file descriptors.

Kaynak: https://cwe.mitre.org/data/definitions/1050.html

## CWE-1051: Initialization with Hard-Coded Network Resource Configuration Data

The product initializes data using hard-coded values that act as network resource identifiers.

Kaynak: https://cwe.mitre.org/data/definitions/1051.html

## CWE-1052: Excessive Use of Hard-Coded Literals in Initialization

The product initializes a data element using a hard-coded literal that is not a simple integer or static constant element.

Kaynak: https://cwe.mitre.org/data/definitions/1052.html

## CWE-1053: Missing Documentation for Design

The product does not have documentation that represents how it is designed.

Kaynak: https://cwe.mitre.org/data/definitions/1053.html

## CWE-1054: Invocation of a Control Element at an Unnecessarily Deep Horizontal Layer

The code at one architectural layer invokes code that resides at a deeper layer than the adjacent layer, i.e., the invocation skips at least one layer, and the invoked code is not part of a vertical utility layer that can be referenced from any horizontal layer.

Kaynak: https://cwe.mitre.org/data/definitions/1054.html

## CWE-1055: Multiple Inheritance from Concrete Classes

The product contains a class with inheritance from more than one concrete class.

Kaynak: https://cwe.mitre.org/data/definitions/1055.html

## CWE-1056: Invokable Control Element with Variadic Parameters

A named-callable or method control element has a signature that supports a variable (variadic) number of parameters or arguments.

Kaynak: https://cwe.mitre.org/data/definitions/1056.html

## CWE-1057: Data Access Operations Outside of Expected Data Manager Component

The product uses a dedicated, central data manager component as required by design, but it contains code that performs data-access operations that do not use this data manager.

Kaynak: https://cwe.mitre.org/data/definitions/1057.html

## CWE-1058: Invokable Control Element in Multi-Thread Context with non-Final Static Storable or Member Element

The code contains a function or method that operates in a multi-threaded environment but owns an unsafe non-final static storable or member data element.

Kaynak: https://cwe.mitre.org/data/definitions/1058.html

## CWE-1059: Insufficient Technical Documentation

The product does not contain sufficient technical or engineering documentation (whether on paper or in electronic form) that contains descriptions of all of the relevant software/hardware elements of the product.

Kaynak: https://cwe.mitre.org/data/definitions/1059.html

## CWE-1060: Excessive Number of Inefficient Server-Side Data Accesses

The product performs too many data queries without using efficient data processing functionality such as stored procedures.

Kaynak: https://cwe.mitre.org/data/definitions/1060.html

## CWE-1061: Insufficient Encapsulation

The product does not sufficiently hide the internal representation and implementation details of data or methods.

Kaynak: https://cwe.mitre.org/data/definitions/1061.html

## CWE-1062: Parent Class with References to Child Class

The code has a parent class that contains references to a child class, its methods, or its members.

Kaynak: https://cwe.mitre.org/data/definitions/1062.html

## CWE-1063: Creation of Class Instance within a Static Code Block

A static code block creates an instance of a class.

Kaynak: https://cwe.mitre.org/data/definitions/1063.html

## CWE-1064: Invokable Control Element with Signature Containing an Excessive Number of Parameters

The product contains a function, subroutine, or method whose signature has an unnecessarily large number of parameters/arguments.

Kaynak: https://cwe.mitre.org/data/definitions/1064.html

## CWE-1065: Runtime Resource Management Control Element in a Component Built to Run on Application Servers

The product uses deployed components from application servers, but it also uses low-level functions/methods for management of resources, instead of the API provided by the application server.

Kaynak: https://cwe.mitre.org/data/definitions/1065.html

## CWE-1066: Missing Serialization Control Element

The product contains a serializable data element that does not have an associated serialization method.

Kaynak: https://cwe.mitre.org/data/definitions/1066.html

## CWE-1067: Excessive Execution of Sequential Searches of Data Resource

The product contains a data query against an SQL table or view that is configured in a way that does not utilize an index and may cause sequential searches to be performed.

Kaynak: https://cwe.mitre.org/data/definitions/1067.html

## CWE-1068: Inconsistency Between Implementation and Documented Design

The implementation of the product is not consistent with the design as described within the relevant documentation.

Kaynak: https://cwe.mitre.org/data/definitions/1068.html

## CWE-1069: Empty Exception Block

An invokable code block contains an exception handling block that does not contain any code, i.e. is empty.

Kaynak: https://cwe.mitre.org/data/definitions/1069.html

## CWE-1070: Serializable Data Element Containing non-Serializable Item Elements

The product contains a serializable, storable data element such as a field or member, but the data element contains member elements that are not serializable.

Kaynak: https://cwe.mitre.org/data/definitions/1070.html

## CWE-1071: Empty Code Block

The source code contains a block that does not contain any code, i.e., the block is empty.

Kaynak: https://cwe.mitre.org/data/definitions/1071.html

## CWE-1072: Data Resource Access without Use of Connection Pooling

The product accesses a data resource through a database without using a connection pooling capability.

Kaynak: https://cwe.mitre.org/data/definitions/1072.html

## CWE-1073: Non-SQL Invokable Control Element with Excessive Number of Data Resource Accesses

The product contains a client with a function or method that contains a large number of data accesses/queries that are sent through a data manager, i.e., does not use efficient database capabilities.

Kaynak: https://cwe.mitre.org/data/definitions/1073.html

## CWE-1074: Class with Excessively Deep Inheritance

A class has an inheritance level that is too high, i.e., it has a large number of parent classes.

Kaynak: https://cwe.mitre.org/data/definitions/1074.html

## CWE-1075: Unconditional Control Flow Transfer outside of Switch Block

The product performs unconditional control transfer (such as a "goto") in code outside of a branching structure such as a switch block.

Kaynak: https://cwe.mitre.org/data/definitions/1075.html

## CWE-1076: Insufficient Adherence to Expected Conventions

The product's architecture, source code, design, documentation, or other artifact does not follow required conventions.

Kaynak: https://cwe.mitre.org/data/definitions/1076.html

## CWE-1077: Floating Point Comparison with Incorrect Operator

The code performs a comparison such as an equality test between two float (floating point) values, but it uses comparison operators that do not account for the possibility of loss of precision.

Kaynak: https://cwe.mitre.org/data/definitions/1077.html

## CWE-1078: Inappropriate Source Code Style or Formatting

The source code does not follow desired style or formatting for indentation, white space, comments, etc.

Kaynak: https://cwe.mitre.org/data/definitions/1078.html

## CWE-1079: Parent Class without Virtual Destructor Method

A parent class contains one or more child classes, but the parent class does not have a virtual destructor method.

Kaynak: https://cwe.mitre.org/data/definitions/1079.html

## CWE-1080: Source Code File with Excessive Number of Lines of Code

A source code file has too many lines of code.

Kaynak: https://cwe.mitre.org/data/definitions/1080.html

## CWE-1082: Class Instance Self Destruction Control Element

The code contains a class instance that calls the method or function to delete or destroy itself, e.g., use of "delete this" in C++.

Kaynak: https://cwe.mitre.org/data/definitions/1082.html

## CWE-1083: Data Access from Outside Expected Data Manager Component

The product is intended to manage data access through a particular data manager component such as a relational or non-SQL database, but it contains code that performs data access operations without using that component.

Kaynak: https://cwe.mitre.org/data/definitions/1083.html

## CWE-1084: Invokable Control Element with Excessive File or Data Access Operations

A function or method contains too many operations that utilize a data manager or file resource.

Kaynak: https://cwe.mitre.org/data/definitions/1084.html

## CWE-1085: Invokable Control Element with Excessive Volume of Commented-out Code

A function, method, procedure, etc. contains an excessive amount of code that has been commented out within its body.

Kaynak: https://cwe.mitre.org/data/definitions/1085.html

## CWE-1086: Class with Excessive Number of Child Classes

A class contains an unnecessarily large number of child classes.

Kaynak: https://cwe.mitre.org/data/definitions/1086.html

## CWE-1087: Class with Virtual Method without a Virtual Destructor

A class contains a virtual method, but the method does not have an associated virtual destructor.

Kaynak: https://cwe.mitre.org/data/definitions/1087.html

## CWE-1088: Synchronous Access of Remote Resource without Timeout

The code has a synchronous call to a remote resource, but there is no timeout for the call, or the timeout is set to infinite.

Kaynak: https://cwe.mitre.org/data/definitions/1088.html

## CWE-1089: Large Data Table with Excessive Number of Indices

The product uses a large data table that contains an excessively large number of indices.

Kaynak: https://cwe.mitre.org/data/definitions/1089.html

## CWE-1090: Method Containing Access of a Member Element from Another Class

A method for a class performs an operation that directly accesses a member element from another class.

Kaynak: https://cwe.mitre.org/data/definitions/1090.html

## CWE-1091: Use of Object without Invoking Destructor Method

The product contains a method that accesses an object but does not later invoke the element's associated finalize/destructor method.

Kaynak: https://cwe.mitre.org/data/definitions/1091.html

## CWE-1092: Use of Same Invokable Control Element in Multiple Architectural Layers

The product uses the same control element across multiple architectural layers.

Kaynak: https://cwe.mitre.org/data/definitions/1092.html

## CWE-1093: Excessively Complex Data Representation

The product uses an unnecessarily complex internal representation for its data structures or interrelationships between those structures.

Kaynak: https://cwe.mitre.org/data/definitions/1093.html

## CWE-1094: Excessive Index Range Scan for a Data Resource

The product contains an index range scan for a large data table, but the scan can cover a large number of rows.

Kaynak: https://cwe.mitre.org/data/definitions/1094.html

## CWE-1095: Loop Condition Value Update within the Loop

The product uses a loop with a control flow condition based on a value that is updated within the body of the loop.

Kaynak: https://cwe.mitre.org/data/definitions/1095.html

## CWE-1096: Singleton Class Instance Creation without Proper Locking or Synchronization

The product implements a Singleton design pattern but does not use appropriate locking or other synchronization mechanism to ensure that the singleton class is only instantiated once.

Kaynak: https://cwe.mitre.org/data/definitions/1096.html

## CWE-1097: Persistent Storable Data Element without Associated Comparison Control Element

The product uses a storable data element that does not have all of the associated functions or methods that are necessary to support comparison.

Kaynak: https://cwe.mitre.org/data/definitions/1097.html

## CWE-1098: Data Element containing Pointer Item without Proper Copy Control Element

The code contains a data element with a pointer that does not have an associated copy or constructor method.

Kaynak: https://cwe.mitre.org/data/definitions/1098.html

## CWE-1099: Inconsistent Naming Conventions for Identifiers

The product's code, documentation, or other artifacts do not consistently use the same naming conventions for variables, callables, groups of related callables, I/O capabilities, data types, file names, or similar types of elements.

Kaynak: https://cwe.mitre.org/data/definitions/1099.html

## CWE-1100: Insufficient Isolation of System-Dependent Functions

The product or code does not isolate system-dependent functionality into separate standalone modules.

Kaynak: https://cwe.mitre.org/data/definitions/1100.html

## CWE-1101: Reliance on Runtime Component in Generated Code

The product uses automatically-generated code that cannot be executed without a specific runtime support component.

Kaynak: https://cwe.mitre.org/data/definitions/1101.html

## CWE-1102: Reliance on Machine-Dependent Data Representation

The code uses a data representation that relies on low-level data representation or constructs that may vary across different processors, physical machines, OSes, or other physical components.

Kaynak: https://cwe.mitre.org/data/definitions/1102.html

## CWE-1103: Use of Platform-Dependent Third Party Components

The product relies on third-party components that do not provide equivalent functionality across all desirable platforms.

Kaynak: https://cwe.mitre.org/data/definitions/1103.html

## CWE-1104: Use of Unmaintained Third Party Components

The product relies on third-party components that are not actively supported or maintained by the original developer or a trusted proxy for the original developer.

Kaynak: https://cwe.mitre.org/data/definitions/1104.html

## CWE-1105: Insufficient Encapsulation of Machine-Dependent Functionality

The product or code uses machine-dependent functionality, but it does not sufficiently encapsulate or isolate this functionality from the rest of the code.

Kaynak: https://cwe.mitre.org/data/definitions/1105.html

## CWE-1106: Insufficient Use of Symbolic Constants

The source code uses literal constants that may need to change or evolve over time, instead of using symbolic constants.

Kaynak: https://cwe.mitre.org/data/definitions/1106.html

## CWE-1107: Insufficient Isolation of Symbolic Constant Definitions

The source code uses symbolic constants, but it does not sufficiently place the definitions of these constants into a more centralized or isolated location.

Kaynak: https://cwe.mitre.org/data/definitions/1107.html

## CWE-1108: Excessive Reliance on Global Variables

The code is structured in a way that relies too much on using or setting global variables throughout various points in the code, instead of preserving the associated information in a narrower, more local context.

Kaynak: https://cwe.mitre.org/data/definitions/1108.html

## CWE-1109: Use of Same Variable for Multiple Purposes

The code contains a callable, block, or other code element in which the same variable is used to control more than one unique task or store more than one instance of data.

Kaynak: https://cwe.mitre.org/data/definitions/1109.html

## CWE-1110: Incomplete Design Documentation

The product's design documentation does not adequately describe control flow, data flow, system initialization, relationships between tasks, components, rationales, or other important aspects of the design.

Kaynak: https://cwe.mitre.org/data/definitions/1110.html

## CWE-1111: Incomplete I/O Documentation

The product's documentation does not adequately define inputs, outputs, or system/software interfaces.

Kaynak: https://cwe.mitre.org/data/definitions/1111.html

## CWE-1112: Incomplete Documentation of Program Execution

The document does not fully define all mechanisms that are used to control or influence how product-specific programs are executed, such as environmental variables, configuration files, registry keys, command-line switches or options, or system settings.

Kaynak: https://cwe.mitre.org/data/definitions/1112.html

## CWE-1113: Inappropriate Comment Style

The source code uses comment styles or formats that are inconsistent or do not follow expected standards for the product.

Kaynak: https://cwe.mitre.org/data/definitions/1113.html

## CWE-1114: Inappropriate Whitespace Style

The source code contains whitespace that is inconsistent across the code or does not follow expected standards for the product.

Kaynak: https://cwe.mitre.org/data/definitions/1114.html

## CWE-1115: Source Code Element without Standard Prologue

The source code contains elements such as source files that do not consistently provide a prologue or header that has been standardized for the project.

Kaynak: https://cwe.mitre.org/data/definitions/1115.html

## CWE-1116: Inaccurate Source Code Comments

The source code contains comments that do not accurately describe or explain aspects of the portion of the code with which the comment is associated.

Kaynak: https://cwe.mitre.org/data/definitions/1116.html

## CWE-1117: Callable with Insufficient Behavioral Summary

The code contains a function or method whose signature and/or associated inline documentation does not sufficiently describe the callable's inputs, outputs, side effects, assumptions, or return codes.

Kaynak: https://cwe.mitre.org/data/definitions/1117.html

## CWE-1118: Insufficient Documentation of Error Handling Techniques

The documentation does not sufficiently describe the techniques that are used for error handling, exception processing, or similar mechanisms.

Kaynak: https://cwe.mitre.org/data/definitions/1118.html

## CWE-1119: Excessive Use of Unconditional Branching

The code uses too many unconditional branches (such as "goto").

Kaynak: https://cwe.mitre.org/data/definitions/1119.html

## CWE-1120: Excessive Code Complexity

The code is too complex, as calculated using a well-defined, quantitative measure.

Kaynak: https://cwe.mitre.org/data/definitions/1120.html

## CWE-1121: Excessive McCabe Cyclomatic Complexity

The code contains McCabe cyclomatic complexity that exceeds a desirable maximum.

Kaynak: https://cwe.mitre.org/data/definitions/1121.html

## CWE-1122: Excessive Halstead Complexity

The code is structured in a way that a Halstead complexity measure exceeds a desirable maximum.

Kaynak: https://cwe.mitre.org/data/definitions/1122.html

## CWE-1123: Excessive Use of Self-Modifying Code

The product uses too much self-modifying code.

Kaynak: https://cwe.mitre.org/data/definitions/1123.html

## CWE-1124: Excessively Deep Nesting

The code contains a callable or other code grouping in which the nesting / branching is too deep.

Kaynak: https://cwe.mitre.org/data/definitions/1124.html

## CWE-1125: Excessive Attack Surface

The product has an attack surface whose quantitative measurement exceeds a desirable maximum.

Kaynak: https://cwe.mitre.org/data/definitions/1125.html

## CWE-1126: Declaration of Variable with Unnecessarily Wide Scope

The source code declares a variable in one scope, but the variable is only used within a narrower scope.

Kaynak: https://cwe.mitre.org/data/definitions/1126.html

## CWE-1127: Compilation with Insufficient Warnings or Errors

The code is compiled without sufficient warnings enabled.

Kaynak: https://cwe.mitre.org/data/definitions/1127.html

## CWE-1164: Irrelevant Code

The product contains code that is not essential for execution, i.e., makes no state changes and has no side effects that alter data or control flow - or is unreachable under any circumstances - such that removal of the code would have no impact to intended functionality or correctness.

Kaynak: https://cwe.mitre.org/data/definitions/1164.html

## CWE-1173: Improper Use of Validation Framework

The product does not use, or incorrectly uses, an input validation framework that is provided by the source language, framework, or an independent library.

Kaynak: https://cwe.mitre.org/data/definitions/1173.html

## CWE-1174: ASP.NET Misconfiguration: Improper Model Validation

The ASP.NET application does not use, or incorrectly uses, the model validation framework.

Kaynak: https://cwe.mitre.org/data/definitions/1174.html

## CWE-1176: Inefficient CPU Computation

The product performs CPU computations using algorithms that are not as efficient as they could be for the needs of the developer, i.e., the computations can be optimized further.

Kaynak: https://cwe.mitre.org/data/definitions/1176.html

## CWE-1177: Use of Prohibited Code

The product uses a function, library, or third party component that has been explicitly prohibited, whether by the developer or the customer.

Kaynak: https://cwe.mitre.org/data/definitions/1177.html

## CWE-1188: Initialization of a Resource with an Insecure Default

The product initializes or sets a resource with a default that is intended to be changed by the product's installer, administrator, or maintainer, but the default is not secure.

Kaynak: https://cwe.mitre.org/data/definitions/1188.html

## CWE-1189: Improper Isolation of Shared Resources on System-on-a-Chip (SoC)

The System-On-a-Chip (SoC) does not properly isolate shared resources between trusted and untrusted agents.

Kaynak: https://cwe.mitre.org/data/definitions/1189.html

## CWE-1190: DMA Device Enabled Too Early in Boot Phase

The product enables a Direct Memory Access (DMA) capable device before the security configuration settings are established, which allows an attacker to extract data from or gain privileges on the product.

Kaynak: https://cwe.mitre.org/data/definitions/1190.html

## CWE-1191: On-Chip Debug and Test Interface With Improper Access Control

The chip does not implement or does not correctly perform access control to check whether users are authorized to access internal registers and test modes through the physical debug/test interface.

Kaynak: https://cwe.mitre.org/data/definitions/1191.html

## CWE-1192: Improper Identifier for IP Block used in System-On-Chip (SOC)

The System-on-Chip (SoC) does not have unique, immutable identifiers for each of its components.

Kaynak: https://cwe.mitre.org/data/definitions/1192.html

## CWE-1193: Power-On of Untrusted Execution Core Before Enabling Fabric Access Control

The product enables components that contain untrusted firmware before memory and fabric access controls have been enabled.

Kaynak: https://cwe.mitre.org/data/definitions/1193.html

## CWE-1204: Generation of Weak Initialization Vector (IV)

The product uses a cryptographic primitive that uses an Initialization Vector (IV), but the product does not generate IVs that are sufficiently unpredictable or unique according to the expected cryptographic requirements for that primitive.

Kaynak: https://cwe.mitre.org/data/definitions/1204.html

## CWE-1209: Failure to Disable Reserved Bits

The reserved bits in a hardware design are not disabled prior to production.

Kaynak: https://cwe.mitre.org/data/definitions/1209.html

## CWE-1220: Insufficient Granularity of Access Control

The product implements access controls via a policy or other feature with the intention to disable or restrict accesses (reads and/or writes) to assets in a system from untrusted agents. However, implemented access controls lack the required granularity

Kaynak: https://cwe.mitre.org/data/definitions/1220.html

## CWE-1221: Incorrect Register Defaults or Module Parameters

Hardware description language code incorrectly defines register defaults or hardware Intellectual Property (IP) parameters to insecure values.

Kaynak: https://cwe.mitre.org/data/definitions/1221.html

## CWE-1222: Insufficient Granularity of Address Regions Protected by Register Locks

The product defines a large address region protected from modification by the same register lock control bit. This results in a conflict between the functional requirement that some addresses need to be writable by software during operation and the security requirement that the system configuration lock bit must be set during the boot process.

Kaynak: https://cwe.mitre.org/data/definitions/1222.html

## CWE-1223: Race Condition for Write-Once Attributes

A write-once register in hardware design is programmable by an untrusted software component earlier than the trusted software component, resulting in a race condition issue.

Kaynak: https://cwe.mitre.org/data/definitions/1223.html

## CWE-1224: Improper Restriction of Write-Once Bit Fields

The hardware design control register "sticky bits" or write-once bit fields are improperly implemented, such that they can be reprogrammed by software.

Kaynak: https://cwe.mitre.org/data/definitions/1224.html

## CWE-1229: Creation of Emergent Resource

The product manages resources or behaves in a way that indirectly creates a new, distinct resource that can be used by attackers in violation of the intended policy.

Kaynak: https://cwe.mitre.org/data/definitions/1229.html

## CWE-1230: Exposure of Sensitive Information Through Metadata

The product prevents direct access to a resource containing sensitive information, but it does not sufficiently limit access to metadata that is derived from the original, sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/1230.html

## CWE-1231: Improper Prevention of Lock Bit Modification

The product uses a trusted lock bit for restricting access to registers, address regions, or other resources, but the product does not prevent the value of the lock bit from being modified after it has been set.

Kaynak: https://cwe.mitre.org/data/definitions/1231.html

## CWE-1232: Improper Lock Behavior After Power State Transition

Register lock bit protection disables changes to system configuration once the bit is set. Some of the protected registers or lock bits become programmable after power state transitions (e.g., Entry and wake from low power sleep modes) causing the system configuration to be changeable.

Kaynak: https://cwe.mitre.org/data/definitions/1232.html

## CWE-1233: Security-Sensitive Hardware Controls with Missing Lock Bit Protection

The product uses a register lock bit protection mechanism, but it does not ensure that the lock bit prevents modification of system registers or controls that perform changes to important hardware system configuration.

Kaynak: https://cwe.mitre.org/data/definitions/1233.html

## CWE-1234: Hardware Internal or Debug Modes Allow Override of Locks

System configuration protection may be bypassed during debug mode.

Kaynak: https://cwe.mitre.org/data/definitions/1234.html

## CWE-1235: Incorrect Use of Autoboxing and Unboxing for Performance Critical Operations

The code uses boxed primitives, which may introduce inefficiencies into performance-critical operations.

Kaynak: https://cwe.mitre.org/data/definitions/1235.html

## CWE-1236: Improper Neutralization of Formula Elements in a CSV File

The product saves user-provided information into a Comma-Separated Value (CSV) file, but it does not neutralize or incorrectly neutralizes special elements that could be interpreted as a command when the file is opened by a spreadsheet product.

Kaynak: https://cwe.mitre.org/data/definitions/1236.html

## CWE-1239: Improper Zeroization of Hardware Register

The hardware product does not properly clear sensitive information from built-in registers when the user of the hardware block changes.

Kaynak: https://cwe.mitre.org/data/definitions/1239.html

## CWE-1240: Use of a Cryptographic Primitive with a Risky Implementation

To fulfill the need for a cryptographic primitive, the product implements a cryptographic algorithm using a non-standard, unproven, or disallowed/non-compliant cryptographic implementation.

Kaynak: https://cwe.mitre.org/data/definitions/1240.html

## CWE-1241: Use of Predictable Algorithm in Random Number Generator

The device uses an algorithm that is predictable and generates a pseudo-random number.

Kaynak: https://cwe.mitre.org/data/definitions/1241.html

## CWE-1242: Inclusion of Undocumented Features or Chicken Bits

The device includes chicken bits or undocumented features that can create entry points for unauthorized actors.

Kaynak: https://cwe.mitre.org/data/definitions/1242.html

## CWE-1243: Sensitive Non-Volatile Information Not Protected During Debug

Access to security-sensitive information stored in fuses is not limited during debug.

Kaynak: https://cwe.mitre.org/data/definitions/1243.html

## CWE-1244: Internal Asset Exposed to Unsafe Debug Access Level or State

The product uses physical debug or test interfaces with support for multiple access levels, but it assigns the wrong debug access level to an internal asset, providing unintended access to the asset from untrusted debug agents.

Kaynak: https://cwe.mitre.org/data/definitions/1244.html

## CWE-1245: Improper Finite State Machines (FSMs) in Hardware Logic

Faulty finite state machines (FSMs) in the hardware logic allow an attacker to put the system in an undefined state, to cause a denial of service (DoS) or gain privileges on the victim's system.

Kaynak: https://cwe.mitre.org/data/definitions/1245.html

## CWE-1246: Improper Write Handling in Limited-write Non-Volatile Memories

The product does not implement or incorrectly implements wear leveling operations in limited-write non-volatile memories.

Kaynak: https://cwe.mitre.org/data/definitions/1246.html

## CWE-1247: Improper Protection Against Voltage and Clock Glitches

The device does not contain or contains incorrectly implemented circuitry or sensors to detect and mitigate voltage and clock glitches and protect sensitive information or software contained on the device.

Kaynak: https://cwe.mitre.org/data/definitions/1247.html

## CWE-1248: Semiconductor Defects in Hardware Logic with Security-Sensitive Implications

The security-sensitive hardware module contains semiconductor defects.

Kaynak: https://cwe.mitre.org/data/definitions/1248.html

## CWE-1249: Application-Level Admin Tool with Inconsistent View of Underlying Operating System

The product provides an application for administrators to manage parts of the underlying operating system, but the application does not accurately identify all of the relevant entities or resources that exist in the OS; that is, the application's model of the OS's state is inconsistent with the OS's actual state.

Kaynak: https://cwe.mitre.org/data/definitions/1249.html

## CWE-1250: Improper Preservation of Consistency Between Independent Representations of Shared State

The product has or supports multiple distributed components or sub-systems that are each required to keep their own local copy of shared data - such as state or cache - but the product does not ensure that all local copies remain consistent with each other.

Kaynak: https://cwe.mitre.org/data/definitions/1250.html

## CWE-1251: Mirrored Regions with Different Values

The product's architecture mirrors regions without ensuring that their contents always stay in sync.

Kaynak: https://cwe.mitre.org/data/definitions/1251.html

## CWE-1252: CPU Hardware Not Configured to Support Exclusivity of Write and Execute Operations

The CPU is not configured to provide hardware support for exclusivity of write and execute operations on memory. This allows an attacker to execute data from all of memory.

Kaynak: https://cwe.mitre.org/data/definitions/1252.html

## CWE-1253: Incorrect Selection of Fuse Values

The logic level used to set a system to a secure state relies on a fuse being unblown.

Kaynak: https://cwe.mitre.org/data/definitions/1253.html

## CWE-1254: Incorrect Comparison Logic Granularity

The product's comparison logic is performed over a series of steps rather than across the entire string in one operation. If there is a comparison logic failure on one of these steps, the operation may be vulnerable to a timing attack that can result in the interception of the process for nefarious purposes.

Kaynak: https://cwe.mitre.org/data/definitions/1254.html

## CWE-1255: Comparison Logic is Vulnerable to Power Side-Channel Attacks

A device's real time power consumption may be monitored during security token evaluation and the information gleaned may be used to determine the value of the reference token.

Kaynak: https://cwe.mitre.org/data/definitions/1255.html

## CWE-1256: Improper Restriction of Software Interfaces to Hardware Features

The product provides software-controllable device functionality for capabilities such as power and clock management, but it does not properly limit functionality that can lead to modification of hardware memory or register bits, or the ability to observe physical side channels.

Kaynak: https://cwe.mitre.org/data/definitions/1256.html

## CWE-1257: Improper Access Control Applied to Mirrored or Aliased Memory Regions

Aliased or mirrored memory regions in hardware designs may have inconsistent read/write permissions enforced by the hardware.

Kaynak: https://cwe.mitre.org/data/definitions/1257.html

## CWE-1258: Exposure of Sensitive System Information Due to Uncleared Debug Information

The hardware product enters debug mode but does not fully clear security-sensitive values, such as keys and intermediate values in cryptographic operations.

Kaynak: https://cwe.mitre.org/data/definitions/1258.html

## CWE-1259: Improper Restriction of Security Token Assignment

The System-On-A-Chip (SoC) implements a Security Token mechanism to differentiate what actions are allowed or disallowed when a transaction originates from an entity. However, the Security Tokens are improperly protected, such as improperly restricting the assignment to trusted components.

Kaynak: https://cwe.mitre.org/data/definitions/1259.html

## CWE-1260: Improper Handling of Overlap Between Protected Memory Ranges

The product allows address regions to overlap, which can result in the bypassing of intended memory protection.

Kaynak: https://cwe.mitre.org/data/definitions/1260.html

## CWE-1261: Improper Handling of Single Event Upsets

The hardware logic does not effectively handle when single-event upsets (SEUs) occur.

Kaynak: https://cwe.mitre.org/data/definitions/1261.html

## CWE-1262: Improper Access Control for Register Interface

The product uses memory-mapped I/O registers that act as an interface to hardware functionality from software, but there is improper access control to those registers.

Kaynak: https://cwe.mitre.org/data/definitions/1262.html

## CWE-1263: Improper Physical Access Control

The product is designed with access restricted to certain information, but it does not sufficiently protect against an unauthorized actor with physical access to these areas.

Kaynak: https://cwe.mitre.org/data/definitions/1263.html

## CWE-1264: Hardware Logic with Insecure De-Synchronization between Control and Data Channels

The hardware logic for error handling and security checks can incorrectly forward data before the security check is complete.

Kaynak: https://cwe.mitre.org/data/definitions/1264.html

## CWE-1265: Unintended Reentrant Invocation of Non-reentrant Code Via Nested Calls

The product invokes code that is believed to be reentrant, but the code performs a call that unintentionally produces a nested invocation of non-reentrant code.

Kaynak: https://cwe.mitre.org/data/definitions/1265.html

## CWE-1266: Improper Scrubbing of Sensitive Data from Decommissioned Device

The product does not properly provide a capability for the product administrator to remove sensitive data at the time the product is decommissioned. A scrubbing capability could be missing, insufficient, or incorrect.

Kaynak: https://cwe.mitre.org/data/definitions/1266.html

## CWE-1267: Policy Uses Obsolete Encoding

The product uses an encoding mechanism that is no longer trusted, i.e., an obsolete encoding, to implement access controls.

Kaynak: https://cwe.mitre.org/data/definitions/1267.html

## CWE-1268: Policy Privileges are not Assigned Consistently Between Control and Data Agents

The product's hardware-enforced access control for a particular resource improperly accounts for privilege discrepancies between control and write policies.

Kaynak: https://cwe.mitre.org/data/definitions/1268.html

## CWE-1269: Product Released in Non-Release Configuration

The product released to market is released in pre-production or manufacturing configuration.

Kaynak: https://cwe.mitre.org/data/definitions/1269.html

## CWE-1270: Generation of Incorrect Security Tokens

The product implements a Security Token mechanism to differentiate what actions are allowed or disallowed when a transaction originates from an entity. However, the Security Tokens generated in the system are incorrect.

Kaynak: https://cwe.mitre.org/data/definitions/1270.html

## CWE-1271: Uninitialized Value on Reset for Registers Holding Security Settings

Security-critical logic is not set to a known value on reset.

Kaynak: https://cwe.mitre.org/data/definitions/1271.html

## CWE-1272: Sensitive Information Uncleared Before Debug/Power State Transition

The product performs a power or debug state transition, but it does not clear sensitive information that should no longer be accessible due to changes to information access restrictions.

Kaynak: https://cwe.mitre.org/data/definitions/1272.html

## CWE-1273: Device Unlock Credential Sharing

The credentials necessary for unlocking a device are shared across multiple parties and may expose sensitive information.

Kaynak: https://cwe.mitre.org/data/definitions/1273.html

## CWE-1274: Improper Access Control for Volatile Memory Containing Boot Code

The product conducts a secure-boot process that transfers bootloader code from Non-Volatile Memory (NVM) into Volatile Memory (VM), but it does not have sufficient access control or other protections for the Volatile Memory.

Kaynak: https://cwe.mitre.org/data/definitions/1274.html

## CWE-1275: Sensitive Cookie with Improper SameSite Attribute

The SameSite attribute for sensitive cookies is not set, or an insecure value is used.

Kaynak: https://cwe.mitre.org/data/definitions/1275.html

## CWE-1276: Hardware Child Block Incorrectly Connected to Parent System

Signals between a hardware IP and the parent system design are incorrectly connected.

Kaynak: https://cwe.mitre.org/data/definitions/1276.html

## CWE-1277: Firmware Not Updateable

The product does not provide its users with the ability to update or patch its firmware to address any vulnerabilities or weaknesses that may be present.

Kaynak: https://cwe.mitre.org/data/definitions/1277.html

## CWE-1278: Missing Protection Against Hardware Reverse Engineering Using Integrated Circuit (IC) Imaging Techniques

Information stored in hardware may be recovered by an attacker with the capability to capture and analyze images of the integrated circuit using techniques such as scanning electron microscopy.

Kaynak: https://cwe.mitre.org/data/definitions/1278.html

## CWE-1279: Cryptographic Operations are Run Before Supporting Units are Ready

Performing cryptographic operations without ensuring that the supporting inputs are ready to supply valid data may compromise the cryptographic result.

Kaynak: https://cwe.mitre.org/data/definitions/1279.html

## CWE-1280: Access Control Check Implemented After Asset is Accessed

A product's hardware-based access control check occurs after the asset has been accessed.

Kaynak: https://cwe.mitre.org/data/definitions/1280.html

## CWE-1281: Sequence of Processor Instructions Leads to Unexpected Behavior

Specific combinations of processor instructions lead to undesirable behavior such as locking the processor until a hard reset performed.

Kaynak: https://cwe.mitre.org/data/definitions/1281.html

## CWE-1282: Assumed-Immutable Data is Stored in Writable Memory

Immutable data, such as a first-stage bootloader, device identifiers, and "write-once" configuration settings are stored in writable memory that can be re-programmed or updated in the field.

Kaynak: https://cwe.mitre.org/data/definitions/1282.html

## CWE-1283: Mutable Attestation or Measurement Reporting Data

The register contents used for attestation or measurement reporting data to verify boot flow are modifiable by an adversary.

Kaynak: https://cwe.mitre.org/data/definitions/1283.html

## CWE-1284: Improper Validation of Specified Quantity in Input

The product receives input that is expected to specify a quantity (such as size or length), but it does not validate or incorrectly validates that the quantity has the required properties.

Kaynak: https://cwe.mitre.org/data/definitions/1284.html

## CWE-1285: Improper Validation of Specified Index, Position, or Offset in Input

The product receives input that is expected to specify an index, position, or offset into an indexable resource such as a buffer or file, but it does not validate or incorrectly validates that the specified index/position/offset has the required properties.

Kaynak: https://cwe.mitre.org/data/definitions/1285.html

## CWE-1286: Improper Validation of Syntactic Correctness of Input

The product receives input that is expected to be well-formed - i.e., to comply with a certain syntax - but it does not validate or incorrectly validates that the input complies with the syntax.

Kaynak: https://cwe.mitre.org/data/definitions/1286.html

## CWE-1287: Improper Validation of Specified Type of Input

The product receives input that is expected to be of a certain type, but it does not validate or incorrectly validates that the input is actually of the expected type.

Kaynak: https://cwe.mitre.org/data/definitions/1287.html

## CWE-1288: Improper Validation of Consistency within Input

The product receives a complex input with multiple elements or fields that must be consistent with each other, but it does not validate or incorrectly validates that the input is actually consistent.

Kaynak: https://cwe.mitre.org/data/definitions/1288.html

## CWE-1289: Improper Validation of Unsafe Equivalence in Input

The product receives an input value that is used as a resource identifier or other type of reference, but it does not validate or incorrectly validates that the input is equivalent to a potentially-unsafe value.

Kaynak: https://cwe.mitre.org/data/definitions/1289.html

## CWE-1290: Incorrect Decoding of Security Identifiers

The product implements a decoding mechanism to decode certain bus-transaction signals to security identifiers, but it decodes an untrusted agent's security identifier into a trusted agent's security identifier.

Kaynak: https://cwe.mitre.org/data/definitions/1290.html

## CWE-1291: Public Key Re-Use for Signing both Debug and Production Code

The same public key is used for signing both debug and production code.

Kaynak: https://cwe.mitre.org/data/definitions/1291.html

## CWE-1292: Incorrect Conversion of Security Identifiers

The product implements a conversion mechanism to map certain bus-transaction signals to security identifiers, but this conversion between protocols is incorrectly implemented.

Kaynak: https://cwe.mitre.org/data/definitions/1292.html

## CWE-1293: Missing Source Correlation of Multiple Independent Data

The product relies on one source of data, preventing the ability to detect if an adversary has compromised a data source.

Kaynak: https://cwe.mitre.org/data/definitions/1293.html

## CWE-1294: Insecure Security Identifier Mechanism

The System-on-Chip (SoC) implements a Security Identifier mechanism to differentiate what actions are allowed or disallowed when a transaction originates from an entity. However, the Security Identifiers are not correctly implemented.

Kaynak: https://cwe.mitre.org/data/definitions/1294.html

## CWE-1295: Debug Messages Revealing Unnecessary Information

The product fails to adequately prevent the revealing of unnecessary and potentially sensitive system information within debugging messages.

Kaynak: https://cwe.mitre.org/data/definitions/1295.html

## CWE-1296: Incorrect Chaining or Granularity of Debug Components

The product's debug components contain incorrect chaining or granularity of debug components.

Kaynak: https://cwe.mitre.org/data/definitions/1296.html

## CWE-1297: Unprotected Confidential Information on Device is Accessible by OSAT Vendors

The product does not adequately protect confidential information on the device from being accessed by Outsourced Semiconductor Assembly and Test (OSAT) vendors.

Kaynak: https://cwe.mitre.org/data/definitions/1297.html

## CWE-1298: Hardware Logic Contains Race Conditions

A race condition in the hardware logic results in undermining security guarantees of the system.

Kaynak: https://cwe.mitre.org/data/definitions/1298.html

## CWE-1299: Missing Protection Mechanism for Alternate Hardware Interface

The lack of protections on alternate paths to access control-protected assets (such as unprotected shadow registers and other external facing unguarded interfaces) allows an attacker to bypass existing protections to the asset that are only performed against the primary path.

Kaynak: https://cwe.mitre.org/data/definitions/1299.html

## CWE-1300: Improper Protection of Physical Side Channels

The device does not contain sufficient protection mechanisms to prevent physical side channels from exposing sensitive information due to patterns in physically observable phenomena such as variations in power consumption, electromagnetic emissions (EME), or acoustic emissions.

Kaynak: https://cwe.mitre.org/data/definitions/1300.html

## CWE-1301: Insufficient or Incomplete Data Removal within Hardware Component

The product's data removal process does not completely delete all data and potentially sensitive information within hardware components.

Kaynak: https://cwe.mitre.org/data/definitions/1301.html

## CWE-1302: Missing Source Identifier in Entity Transactions on a System-On-Chip (SOC)

The product implements a security identifier mechanism to differentiate what actions are allowed or disallowed when a transaction originates from an entity, but the entity does not consistently include the necessary Security Identifier with a security-critical transaction.

Kaynak: https://cwe.mitre.org/data/definitions/1302.html

## CWE-1303: Non-Transparent Sharing of Microarchitectural Resources

Hardware structures shared across execution contexts (e.g., caches and branch predictors) can violate the expected architecture isolation between contexts.

Kaynak: https://cwe.mitre.org/data/definitions/1303.html

## CWE-1304: Improperly Preserved Integrity of Hardware Configuration State During a Power Save/Restore Operation

The product performs a power save/restore operation, but it does not ensure that the integrity of the configuration state is maintained and/or verified between the beginning and ending of the operation.

Kaynak: https://cwe.mitre.org/data/definitions/1304.html

## CWE-1310: Missing Ability to Patch ROM Code

Missing an ability to patch ROM code may leave a System or System-on-Chip (SoC) in a vulnerable state.

Kaynak: https://cwe.mitre.org/data/definitions/1310.html

## CWE-1311: Improper Translation of Security Attributes by Fabric Bridge

The fabric bridge incorrectly translates security attributes from either trusted to untrusted or from untrusted to trusted when converting from one fabric protocol to another.

Kaynak: https://cwe.mitre.org/data/definitions/1311.html

## CWE-1312: Missing Protection for Mirrored Regions in On-Chip Fabric Firewall

The firewall in an on-chip fabric protects the main addressed region, but it does not protect any mirrored memory or memory-mapped-IO (MMIO) regions.

Kaynak: https://cwe.mitre.org/data/definitions/1312.html

## CWE-1313: Hardware Allows Activation of Test or Debug Logic at Runtime

During runtime, the hardware allows for test or debug logic (feature) to be activated, which allows for changing the state of the hardware. This feature can alter the intended behavior of the system and allow for alteration and leakage of sensitive data by an adversary.

Kaynak: https://cwe.mitre.org/data/definitions/1313.html

## CWE-1314: Missing Write Protection for Parametric Data Values

The device does not write-protect the parametric data values for sensors that scale the sensor value, allowing untrusted software to manipulate the apparent result and potentially damage hardware or cause operational failure.

Kaynak: https://cwe.mitre.org/data/definitions/1314.html

## CWE-1315: Improper Setting of Bus Controlling Capability in Fabric End-point

The bus controller enables bits in the fabric end-point to allow responder devices to control transactions on the fabric.

Kaynak: https://cwe.mitre.org/data/definitions/1315.html

## CWE-1316: Fabric-Address Map Allows Programming of Unwarranted Overlaps of Protected and Unprotected Ranges

The address map of the on-chip fabric has protected and unprotected regions overlapping, allowing an attacker to bypass access control to the overlapping portion of the protected region.

Kaynak: https://cwe.mitre.org/data/definitions/1316.html

## CWE-1317: Improper Access Control in Fabric Bridge

The product uses a fabric bridge for transactions between two Intellectual Property (IP) blocks, but the bridge does not properly perform the expected privilege, identity, or other access control checks between those IP blocks.

Kaynak: https://cwe.mitre.org/data/definitions/1317.html

## CWE-1318: Missing Support for Security Features in On-chip Fabrics or Buses

On-chip fabrics or buses either do not support or are not configured to support privilege separation or other security features, such as access control.

Kaynak: https://cwe.mitre.org/data/definitions/1318.html

## CWE-1319: Improper Protection against Electromagnetic Fault Injection (EM-FI)

The device is susceptible to electromagnetic fault injection attacks, causing device internal information to be compromised or security mechanisms to be bypassed.

Kaynak: https://cwe.mitre.org/data/definitions/1319.html

## CWE-1320: Improper Protection for Outbound Error Messages and Alert Signals

Untrusted agents can disable alerts about signal conditions exceeding limits or the response mechanism that handles such alerts.

Kaynak: https://cwe.mitre.org/data/definitions/1320.html

## CWE-1321: Improperly Controlled Modification of Object Prototype Attributes

The product receives input from an upstream component that specifies attributes that are to be initialized or updated in an object, but it does not properly control modifications of attributes of the object prototype.

Kaynak: https://cwe.mitre.org/data/definitions/1321.html

## CWE-1322: Use of Blocking Code in Single-threaded, Non-blocking Context

The product uses a non-blocking model that relies on a single threaded process for features such as scalability, but it contains code that can block when it is invoked.

Kaynak: https://cwe.mitre.org/data/definitions/1322.html

## CWE-1323: Improper Management of Sensitive Trace Data

Trace data collected from several sources on the System-on-Chip (SoC) is stored in unprotected locations or transported to untrusted agents.

Kaynak: https://cwe.mitre.org/data/definitions/1323.html

## CWE-1325: Improperly Controlled Sequential Memory Allocation

The product manages a group of objects or resources and performs a separate memory allocation for each object, but it does not properly limit the total amount of memory that is consumed by all of the combined objects.

Kaynak: https://cwe.mitre.org/data/definitions/1325.html

## CWE-1326: Missing Immutable Root of Trust in Hardware

A missing immutable root of trust in the hardware results in the ability to bypass secure boot or execute untrusted or adversarial boot code.

Kaynak: https://cwe.mitre.org/data/definitions/1326.html

## CWE-1327: Binding to an Unrestricted IP Address

The product assigns the address 0.0.0.0 for a database server, a cloud service/instance, or any computing resource that communicates remotely.

Kaynak: https://cwe.mitre.org/data/definitions/1327.html

## CWE-1328: Security Version Number Mutable to Older Versions

The security version number in the hardware product is mutable, resulting in the ability to downgrade (roll-back) the boot firmware to vulnerable code versions.

Kaynak: https://cwe.mitre.org/data/definitions/1328.html

## CWE-1329: Reliance on Component That is Not Updateable

The product contains a component that cannot be updated or patched in order to remove vulnerabilities or significant bugs.

Kaynak: https://cwe.mitre.org/data/definitions/1329.html

## CWE-1330: Remanent Data Readable after Memory Erase

Confidential information stored in memory circuits is readable or recoverable after being cleared or erased, i.e., there is data remanence.

Kaynak: https://cwe.mitre.org/data/definitions/1330.html

## CWE-1331: Improper Isolation of Shared Resources in Network On Chip (NoC)

The Network On Chip (NoC) does not isolate or incorrectly isolates its on-chip-fabric and internal resources such that they are shared between trusted and untrusted agents, creating timing channels.

Kaynak: https://cwe.mitre.org/data/definitions/1331.html

## CWE-1332: Improper Handling of Faults that Lead to Instruction Skips

The device is missing or incorrectly implements circuitry or sensors that detect and mitigate the skipping of security-critical CPU instructions when they occur.

Kaynak: https://cwe.mitre.org/data/definitions/1332.html

## CWE-1333: Inefficient Regular Expression Complexity

The product uses a regular expression with a worst-case computational complexity that is inefficient and possibly exponential.

Kaynak: https://cwe.mitre.org/data/definitions/1333.html

## CWE-1334: Unauthorized Error Injection Can Degrade Hardware Redundancy

An unauthorized agent can inject errors into a redundant block to deprive the system of redundancy or put the system in a degraded operating mode.

Kaynak: https://cwe.mitre.org/data/definitions/1334.html

## CWE-1335: Incorrect Bitwise Shift of Integer

An integer value is specified to be shifted by a negative amount or an amount greater than or equal to the number of bits contained in the value.

Kaynak: https://cwe.mitre.org/data/definitions/1335.html

## CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine

The product uses a template engine to insert or process externally-influenced input, but it does not neutralize or incorrectly neutralizes special elements or syntax that can be interpreted as template expressions or other code directives when processed by the engine.

Kaynak: https://cwe.mitre.org/data/definitions/1336.html

## CWE-1338: Improper Protections Against Hardware Overheating

A hardware device is missing or has inadequate protection features to prevent overheating.

Kaynak: https://cwe.mitre.org/data/definitions/1338.html

## CWE-1339: Insufficient Precision or Accuracy of a Real Number

The product processes a real number with an implementation in which the number's representation does not preserve required accuracy and precision in its fractional part, causing an incorrect result.

Kaynak: https://cwe.mitre.org/data/definitions/1339.html

## CWE-1341: Multiple Releases of Same Resource or Handle

The product attempts to close or release a resource or handle more than once, without any successful open between the close operations.

Kaynak: https://cwe.mitre.org/data/definitions/1341.html

## CWE-1342: Information Exposure through Microarchitectural State after Transient Execution

The processor does not properly clear microarchitectural state after incorrect microcode assists or speculative execution, resulting in transient execution.

Kaynak: https://cwe.mitre.org/data/definitions/1342.html

## CWE-1351: Improper Handling of Hardware Behavior in Exceptionally Cold Environments

The hardware device, or the firmware running on it, is missing or has incorrect protection mechanisms to maintain goals of security primitives when the device is cooled below standard operating temperatures.

Kaynak: https://cwe.mitre.org/data/definitions/1351.html

## CWE-1357: Reliance on Insufficiently Trustworthy Component

The product is built from multiple separate components, but it uses a component that is not sufficiently trusted to meet expectations for security, reliability, updateability, and maintainability.

Kaynak: https://cwe.mitre.org/data/definitions/1357.html

## CWE-1384: Improper Handling of Physical or Environmental Conditions

The product does not properly handle unexpected physical or environmental conditions that occur naturally or are artificially induced.

Kaynak: https://cwe.mitre.org/data/definitions/1384.html

## CWE-1385: Missing Origin Validation in WebSockets

The product uses a WebSocket, but it does not properly verify that the source of data or communication is valid.

Kaynak: https://cwe.mitre.org/data/definitions/1385.html

## CWE-1386: Insecure Operation on Windows Junction / Mount Point

The product opens a file or directory, but it does not properly prevent the name from being associated with a junction or mount point to a destination that is outside of the intended control sphere.

Kaynak: https://cwe.mitre.org/data/definitions/1386.html

## CWE-1389: Incorrect Parsing of Numbers with Different Radices

The product parses numeric input assuming base 10 (decimal) values, but it does not account for inputs that use a different base number (radix).

Kaynak: https://cwe.mitre.org/data/definitions/1389.html

## CWE-1390: Weak Authentication

The product uses an authentication mechanism to restrict access to specific users or identities, but the mechanism does not sufficiently prove that the claimed identity is correct.

Kaynak: https://cwe.mitre.org/data/definitions/1390.html

## CWE-1391: Use of Weak Credentials

The product uses weak credentials (such as a default key or hard-coded password) that can be calculated, derived, reused, or guessed by an attacker.

Kaynak: https://cwe.mitre.org/data/definitions/1391.html

## CWE-1392: Use of Default Credentials

The product uses default credentials (such as passwords or cryptographic keys) for potentially critical functionality.

Kaynak: https://cwe.mitre.org/data/definitions/1392.html

## CWE-1393: Use of Default Password

The product uses default passwords for potentially critical functionality.

Kaynak: https://cwe.mitre.org/data/definitions/1393.html

## CWE-1394: Use of Default Cryptographic Key

The product uses a default cryptographic key for potentially critical functionality.

Kaynak: https://cwe.mitre.org/data/definitions/1394.html

## CWE-1395: Dependency on Vulnerable Third-Party Component

The product has a dependency on a third-party component that contains one or more known vulnerabilities.

Kaynak: https://cwe.mitre.org/data/definitions/1395.html

## CWE-1419: Incorrect Initialization of Resource

The product attempts to initialize a resource but does not correctly do so, which might leave the resource in an unexpected, incorrect, or insecure state when it is accessed.

Kaynak: https://cwe.mitre.org/data/definitions/1419.html

## CWE-1420: Exposure of Sensitive Information during Transient Execution

A processor event or prediction may allow incorrect operations (or correct operations with incorrect data) to execute transiently, potentially exposing data over a covert channel.

Kaynak: https://cwe.mitre.org/data/definitions/1420.html

## CWE-1421: Exposure of Sensitive Information in Shared Microarchitectural Structures during Transient Execution

A processor event may allow transient operations to access architecturally restricted data (for example, in another address space) in a shared microarchitectural structure (for example, a CPU cache), potentially exposing the data over a covert channel.

Kaynak: https://cwe.mitre.org/data/definitions/1421.html

## CWE-1422: Exposure of Sensitive Information caused by Incorrect Data Forwarding during Transient Execution

A processor event or prediction may allow incorrect or stale data to be forwarded to transient operations, potentially exposing data over a covert channel.

Kaynak: https://cwe.mitre.org/data/definitions/1422.html

## CWE-1423: Exposure of Sensitive Information caused by Shared Microarchitectural Predictor State that Influences Transient Execution

Shared microarchitectural predictor state may allow code to influence transient execution across a hardware boundary, potentially exposing data that is accessible beyond the boundary over a covert channel.

Kaynak: https://cwe.mitre.org/data/definitions/1423.html

## CWE-1426: Improper Validation of Generative AI Output

The product invokes a generative AI/ML component whose behaviors and outputs cannot be directly controlled, but the product does not validate or insufficiently validates the outputs to ensure that they align with the intended security, content, or privacy policy.

Kaynak: https://cwe.mitre.org/data/definitions/1426.html

## CWE-1427: Improper Neutralization of Input Used for LLM Prompting

The product uses externally-provided data to build prompts provided to large language models (LLMs), but the way these prompts are constructed causes the LLM to fail to distinguish between user-supplied inputs and developer provided system directives.

Kaynak: https://cwe.mitre.org/data/definitions/1427.html

## CWE-1428: Reliance on HTTP instead of HTTPS

The product provides or relies on use of HTTP communications when HTTPS is available.

Kaynak: https://cwe.mitre.org/data/definitions/1428.html

## CWE-1429: Missing Security-Relevant Feedback for Unexecuted Operations in Hardware Interface

The product has a hardware interface that silently discards operations in situations for which feedback would be security-relevant, such as the timely detection of failures or attacks.

Kaynak: https://cwe.mitre.org/data/definitions/1429.html

## CWE-1431: Driving Intermediate Cryptographic State/Results to Hardware Module Outputs

The product uses a hardware module implementing a cryptographic algorithm that writes sensitive information about the intermediate state or results of its cryptographic operations via one of its output wires (typically the output port containing the final result).

Kaynak: https://cwe.mitre.org/data/definitions/1431.html

## CWE-1434: Insecure Setting of Generative AI/ML Model Inference Parameters

The product has a component that relies on a generative AI/ML model configured with inference parameters that produce an unacceptably high rate of erroneous or unexpected outputs.

Kaynak: https://cwe.mitre.org/data/definitions/1434.html

## CWE-1461: Hardware Simulation / Synthesis Mismatch

The hardware design contains structures that are interpreted differently during synthesis than during simulation, which cause inconsistencies in security-relevant behavior between the synthesized implementation and the simulation.

Kaynak: https://cwe.mitre.org/data/definitions/1461.html

## CWE-1462: Improper Session Management

The product does not properly manage user-related sessions such as setting appropriate configurations and settings for sessions on creation and handling sessions throughout their lifetime.

Kaynak: https://cwe.mitre.org/data/definitions/1462.html

## CWE-1463: Insufficient Session Timeout Value

The product establishes an authenticated user session, but it does not properly set a timeout for the session. That is, the timeout is set to an excessively large value or is not set at all.

Kaynak: https://cwe.mitre.org/data/definitions/1463.html

## CWE-1464: Improper Session Invalidation

The product establishes a session for an authenticated user, but it does not properly invalidate or terminate the session when it is required.

Kaynak: https://cwe.mitre.org/data/definitions/1464.html

## CWE-1465: Improper Session Invalidation after User Logout

The product provides a logout functionality or otherwise attempts to end an active session for a user, but it does not properly invalidate the session upon logout.

Kaynak: https://cwe.mitre.org/data/definitions/1465.html

## CWE-1466: Improper Session Invalidation after Authentication Credential Change

The product provides a capability for users to change their authentication credentials, such as username or password, but it does not properly invalidate any current authenticated sessions after this authentication credential change.

Kaynak: https://cwe.mitre.org/data/definitions/1466.html

## CWE-1467: Use of Singular Authentication Artifact for Multiple User Sessions

The product provides an authentication artifact, such as an authentication token, for an authenticated user session, but the same artifact is used for every authenticated user session, potentially across multiple different applications.

Kaynak: https://cwe.mitre.org/data/definitions/1467.html

## CWE-1469: Improper Check for Credential Expiration

The product receives a request that includes a credential such as a key, certificate, password, confirmation code, or token, but the product does not check whether the credential is expired.

Kaynak: https://cwe.mitre.org/data/definitions/1469.html

## CWE-1470: Improper External Identity Verification

The product supports user accounts that include a user's external identifier or communications channel - such as email, phone number, social media account, or domain name - but it does not properly verify that the user actually controls the associated identifier or channel.

Kaynak: https://cwe.mitre.org/data/definitions/1470.html

## CWE-1471: Insufficiently Controlled Parser Differential

The product uses a common specification or format that is shared between multiple components or entities, but the components have different parsers that can interpret the same input in different, security-relevant ways.

Kaynak: https://cwe.mitre.org/data/definitions/1471.html

## CWE-1472: Generation of Credential with Long Expiration

The product generates or relies on a credential such as a key, certificate, password, confirmation code, or token, but the credential does not expire or has an expiration that is too long, i.e., the expiration is insufficient for the intended security policy of the product.

Kaynak: https://cwe.mitre.org/data/definitions/1472.html

## CWE-1473: Improper Expiration of Cached Data

The product uses or supports data in a cache, but it does not properly specify an expiration with a date, time, or time period that is sufficient for the intended security policy of the product or its adminstrators.

Kaynak: https://cwe.mitre.org/data/definitions/1473.html

## CWE-1474: Non-Equivalent Data Transformation

The product parses or transforms data into another format, structure, or representation, but the newly-produced data is not semantically equivalent to the original data.

Kaynak: https://cwe.mitre.org/data/definitions/1474.html

## CWE-1475: Incomplete Data/State Propagation

The product passes control to another component or function, or it performs a state transition, but it does not provide some security-critical data/state that is needed by the receiving component/function.

Kaynak: https://cwe.mitre.org/data/definitions/1475.html

## CWE-1476: Improper Request Propagation before Data Reception in Write Transactions in a Bus Architecture

The product uses a multi-manager shared bus architecture with an on-chip interconnect that speculatively propagates a request for a write transaction, but it does not ensure that the remaining steps required by the manager module to complete the request are fulfilled in a timely manner.

Kaynak: https://cwe.mitre.org/data/definitions/1476.html
