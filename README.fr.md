# fast-decomp

*Version anglaise : [README.md](README.md).*

fast-decomp est un décompilateur statique de programmes x86-64, écrit en Rust. Il transforme
chaque fonction d'un exécutable PE ou ELF en pseudo-code proche du C, assez vite pour des jeux
entiers (les 137 813 fonctions de l'éditeur Godot en 23 secondes sur 6 cœurs), pour qu'un agent
d'IA ou une personne puisse lire, fouiller et annoter le programme.

**État :** expérimental. Entrée : code x86-64 produit par MSVC, gcc, clang et mingw.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-speed-dark.svg">
  <img src="docs/assets/benchmark-speed-light.svg" width="860" alt="Temps de décompilation du programme entier sur une échelle logarithmique, fast-decomp contre Ghidra 12.2. Lua : 0,18 s contre 36 s. SQLite (ELF) : 0,41 s contre 94 s. SQLite (PE) : 0,47 s contre 4,2 min. OpenTTD : 6,4 s contre 27 min. Éditeur Godot : 28 s ; Ghidra n'avait produit aucun texte après 6 h 28 min.">
</picture>

Sur les mêmes binaires sans symboles, il est de 201 à 543 fois plus rapide que l'import,
l'analyse et la décompilation complète de Ghidra 12.2 en mode headless
([Comparaison avec Ghidra](#comparaison-avec-ghidra)).

## Ce qu'il produit

`sqlite3_str_append` de SQLite 3.54.1 (domaine public) :

```c
SQLITE_API void sqlite3_str_append(sqlite3_str *p, const char *z, int N){
  assert( z!=0 || N==0 );
  assert( p->zText!=0 || p->nChar==0 || p->accError );
  assert( N>=0 );
  assert( p->accError==0 || p->nAlloc==0 || p->mxAlloc==0 );
  if( p->nChar+N >= p->nAlloc ){
    enlargeAndAppend(p,z,N);
  }else if( N ){
    assert( p->zText );
    p->nChar += N;
    memcpy(&p->zText[p->nChar-N], z, N);
  }
}
```

fast-decomp sur la compilation `gcc -O2` sans symboles (l'en-tête de commentaires est coupé) :

<!-- run-corpus: cp "$FD_CORPUS/bin/sqlite-gcc-O2-stripped" . -->
<!-- output-corpus: fast-decomp decompile sqlite-gcc-O2-stripped --address 0x36fd0 -->
```c
struct s_36fd0_0 { /* likely: the fields this function accesses */
    uint8_t _pad_0x0[8];
    uint64_t f0x8_64; /* pointer */
    uint32_t f0x10_32;
    uint8_t _pad_0x14[4];
    uint32_t f0x18_32;
} __attribute__((packed));
_Static_assert(sizeof(struct s_36fd0_0) == 28, "");

// 0x36fd0 sub_36fd0 (36 bytes)
// likely: the result (heuristic)
uint64_t sub_36fd0(struct s_36fd0_0 *a1, void *a2, uint64_t a3)
{
    uint64_t v1;
    uint32_t v2;

    v1 = a1->f0x18_32;
    v2 = a3 + v1;
    if (v2 >= a1->f0x10_32) {
        return sub_36f90(a1, a2, a3) /* likely */;
    }
    if ((uint32_t)a3 != 0) {
        a1->f0x18_32 = v2;
        return memcpy(v1 + a1->f0x8_64, a2, (int64_t)(int32_t)a3);
    }
    return v1;
}
```

Ce qui est une supposition le dit (`likely`) : ici le résultat, qui est faux (la fonction est
`void`). Trois commandes enregistrent ce qu'un lecteur a compris, dans un dossier de projet placé à
côté du binaire :

<!-- corpus -->
```sh
fast-decomp project init sqlite-gcc-O2-stripped
fast-decomp annotate sqlite-gcc-O2-stripped types --decl "struct sqlite3_str { void *db; char *zText; uint32_t nAlloc; uint32_t mxAlloc; uint32_t nChar; uint8_t accError; uint8_t printfFlags; };"
fast-decomp annotate sqlite-gcc-O2-stripped func 0x36fd0 --name sqlite3_str_append --sig "void sqlite3_str_append(struct sqlite3_str *p, const char *z, int32_t N)"
```

et la même commande affiche alors :

<!-- output-corpus: fast-decomp decompile sqlite-gcc-O2-stripped --address 0x36fd0 -->
```c
struct sqlite3_str; /* the project's type (declared in types.h); members used here: zText, nAlloc, nChar */

// 0x36fd0 sqlite3_str_append (36 bytes)
void sqlite3_str_append(struct sqlite3_str *p, const char *z, uint64_t N)
{
    uint64_t v1;
    uint32_t v2;

    v1 = p->nChar;
    v2 = N + v1;
    if (v2 >= p->nAlloc) {
        sub_36f90(p, z, N) /* likely */; return;
    }
    if ((uint32_t)N != 0) {
        p->nChar = v2;
        memcpy(v1 + p->zText, z, (int64_t)(int32_t)N); return;
    }
    return;
}
```

Une déclaration change les noms et les types, jamais ce que le texte dit que le code calcule (`N`
reste large de 64 bits parce que le code machine additionne tout `rdx`).

Une méthode C++ de l'éditeur Godot 4.3 (compilation mingw officielle, 133 Mo, sans symboles),
obtenue avec `serve` :

<!-- output-big: echo '{"id":1,"op":"decompile","address":"0x142563820","facts":false}' | fast-decomp serve "$FD_CORPUS/big/godot-win64.exe" 2>/dev/null | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["result"]["text"])' -->
```c
// 0x142563820 Control__get_combined_minimum_size (334 bytes)
// likely: the result (heuristic)
uint64_t Control__get_combined_minimum_size(struct Control *this)
{
    uint64_t v1;
    uint128_t v2, v3;
    uint64_t local_30;
    uint64_t local_28;
    uint64_t local_20;

    if (*(uint64_u *)sub_145694570(&g_14581fce0) == 0) {
        if (*(uint8_t *)sub_145694570(&g_145814ca0) == 0 && (this->f0x2d5_8 & 0x40) != 0) {
            sub_1423902c0(&local_28, this);
            local_20 = 0;
            sub_1447a5c70(&local_20, "This function in this node (%s) can only be accessed from either the main thread or a thread group. Use call_deferred() instead.");
            sub_14003cd00(&local_30, &local_20, &local_28);
            sub_1447ddb30("get_combined_minimum_size", "scene/gui/control.cpp", 1689, "Condition \"!is_readable_from_caller_thread()\" is true. Returning: (Size2())", &local_30, 0, 0);
            sub_140022a90(&local_30, local_30);
            sub_140022a90(&local_20, local_20);
            sub_140022a90(&local_28, local_28);
            return 0;
        }
    }
    if (this->f0x580_8 == 0) {
        v1 = this->vt->vf90_get_minimum_size(this) /* likely */;
        this->f0x580_8 = 1;
        v2 = this->f0x5a4_64;
        v3 = v_fcmp_olt32x4(v2, (uint128_t)v1);
        this->f0x578_64 = (~v3 & v2) | ((uint128_t)v1 & v3);
    }
    return this->f0x578_64;
}
```

Le nom vient des chaînes de rapport d'erreur du programme lui-même, la classe de sa RTTI et de
ses vtables ; `this`, les champs et l'appel virtuel sont typés à partir du programme entier.

## Pourquoi l'utiliser

- **Il n'affirme pas ce que le code ne fait pas.** Chaque fait est *prouvé* à partir du code
  machine (sous [neuf prémisses énoncées](docs/guide/validity.md)), *probable* (une heuristique,
  signalée comme telle) ou *affirmé* par votre projet ; les faits probables et affirmés ne
  changent que les noms et les types. Ce qui n'est pas compris est affiché comme une inconnue
  (`__unknown("unlifted fld", ...)`, `__indirect_jump(...)`, `__clobbered_rdx`), ni supprimé ni
  deviné.
- **Il est vérifié.** Le lifter est comparé au vrai processeur sur 1 560 codes d'instruction ;
  l'IR et l'arbre d'instructions imprimé de chaque fonction sont exécutés l'un contre l'autre dans
  un interpréteur ; `fast-decomp selfcheck` le fait pour les 862 105 fonctions des 29 binaires du
  corpus, sans échec ([STATUS.md](docs/STATUS.md#validity)). Les tests aléatoires trouvent des
  différences ; ils ne prouvent rien ([ce que les vérifications peuvent montrer](docs/guide/validity.md)).
- **Il est rapide.** Le pipeline complet, le texte de chaque fonction (`bench --jobs 6`, VM à
  6 cœurs) :

  | Binaire | Fonctions | Temps | Mémoire maximale |
  | --- | ---: | ---: | ---: |
  | SQLite 3.54.1 (gcc -O2, ELF) | 1,646 | 0.37 s | 90 MB |
  | OpenTTD 14.1 (MSVC, PE) | 112,898 | 3.9 s | 411 MB |
  | node 24.22 (ELF, C++) | 104,144 | 14.8 s | 1,175 MB |
  | Godot 4.3 editor (mingw, PE, C++) | 137,813 | 22.6 s | 1,123 MB |

  La sortie est identique à l'octet près quel que soit le nombre de threads.
- **Il est fait pour les agents.** Noms, prototypes, types C et commentaires vont dans un
  *projet*, un dossier de texte brut à côté du binaire, avec un `AGENTS.md` écrit pour ce binaire.
  `fast-decomp serve` analyse le programme une fois et répond depuis la mémoire à des requêtes
  JSON (Godot : 23 s de démarrage, puis 1,1 ms par fonction en médiane) ; `fast-decomp mcp` offre
  la même chose sous forme d'outils Model Context Protocol.
- **Il retrouve le C++.** Classes, méthodes, `this` et appels virtuels à partir de la RTTI et des
  vtables ; noms tirés des chaînes du programme ; fonctions du runtime MSVC liées statiquement,
  reconnues par leur code ; groupes de fonctions qui partagent une structure.

## Démarrage rapide

Prérequis : Rust 1.100 (choisi par `rust-toolchain.toml`) et un compilateur C pour l'exemple ;
testé sous Linux x86-64. Cloner `https://github.com/DimitriFourny/fast-decomp`, puis :

```sh
cargo build --release                       # about a minute on 6 cores
export PATH=$PWD/target/release:$PATH
cc -O2 -o demo crates/fd-cli/tests/project_fixture.c    # a small program to try it on

fast-decomp functions demo --name list      # address, size, instructions, name, flags
fast-decomp decompile demo --function list_sum           # one function, C, to standard output
fast-decomp export demo --out demo-decomp   # every function in its own file, plus index files
fast-decomp project init demo               # demo.fdproj/, with an AGENTS.md for this binary
fast-decomp annotate demo types --decl "struct node { int32_t key; int32_t flags; struct node *next; };"
fast-decomp annotate demo func 0x12c0 --name sum_keys --sig "int32_t sum_keys(struct node *list)"
fast-decomp decompile demo --function sum_keys           # the names and the type, everywhere
echo '{"id":1,"op":"callers","function":"sum_keys"}' | fast-decomp serve demo
```

`0x12c0` est l'adresse que `functions` a affichée ici pour `list_sum` ; utilisez celle de votre
compilation. [Premiers pas](docs/guide/getting-started.md) explique chaque étape (en anglais) ;
[Travailler avec un agent](docs/guide/agents.md) montre une session, une configuration MCP et une
boucle d'agent.

## Comparaison avec Ghidra

Ghidra 12.2 headless avec ses réglages par défaut (import, analyse, décompilation complète) contre
`export`, mêmes fichiers sans symboles, 6 cœurs et 11 Go :

| | Ghidra | fast-decomp |
| --- | --- | --- |
| SQLite (gcc -O2, ELF) | 94 s, 1.9 GB | 0.41 s, 97 MB |
| OpenTTD 14.1 (MSVC) | 27 min, 5.4 GB | 6.4 s, 1.0 GB |
| Godot 4.3 editor | no text after 6.5 h | 28 s, 2.5 GB |

Mesuré le 2026-11-24 (fast-decomp au commit `6ce5878`) ; Ghidra tournait avec une limite de
8 Go et un seul thread de décompilation sur OpenTTD. Méthode, réserves et toutes les autres
mesures : [BENCHMARK.md](docs/BENCHMARK.md).

- **Relectures.** Des modèles relecteurs indépendants ont reçu le source, les deux textes sous
  des étiquettes neutres et le code machine. Sur 60 fonctions C++ de trois jeux MSVC, ils ont
  préféré le texte de fast-decomp dans 47 cas et celui de Ghidra dans 8, et ont trouvé des
  instructions fausses dans 6 textes de fast-decomp et 39 de Ghidra (surtout des arguments
  d'appel perdus) ; sur 30 fonctions de plus, 16 contre 10
  ([détails et limites](docs/MSVC-GROUND-TRUTH.md#8-independent-reviews-of-c-functions-and-what-changed-after-section-7)).
  Sur du C compilé par gcc : [BENCHMARK.md](docs/BENCHMARK.md#independent-reviews).
- **Là où Ghidra est devant.** Texte plus court ; fonctions `void` reconnues plus souvent ;
  fonctions de bibliothèque nommées pour plus de chaînes de compilation ; gestionnaires
  d'exceptions montrés dans leur fonction ; x87 et AVX-512 ; des dizaines d'architectures ; une
  interface graphique et un débogueur.

## Limites

- x86-64, plus une première cible m68k pour les exécutables Hunk et les ROM Kickstart d'Amiga (les
  arguments en registres et sur la pile sont retrouvés, les appels de bibliothèque sont nommés par des
  fichiers `.fd` que vous fournissez avec `--fd-dir DIR`, quand la base de la bibliothèque est connue :
  [M68K.md](docs/internals/M68K.md)). Les instructions x87, MMX et AVX-512 sont des effets
  `__unknown(...)` explicites.
- Du pseudo-code, pas du source qui se recompile ; pour les images m68k, la commande `recomp` émet du
  C qui s'exécute (une fonction par fonction, la mémoire est celle du programme hôte ; avec `--fd-dir`,
  les appels de bibliothèque que les fichiers `.fd` nomment atteignent un point d'accroche de l'hôte par
  nom de bibliothèque et de fonction : [RECOMP.md](docs/internals/RECOMP.md) ; `--cpu 68000` ou `--cpu 68010` lit un
  binaire de 68000 ou de 68010 : les mots que le processeur n'a pas deviennent `fd_trap(s, adresse, "illegal")`
  (`"line_f"`, `"line_a"` pour les lignes F et A, `"address"` pour un branchement à une adresse impaire),
  [M68K.md](docs/internals/M68K.md)).
- Les gestionnaires d'exceptions C++ sont des fonctions séparées, pas des `try`/`catch` dans leur
  fonction parente.
- La classe derrière un appel virtuel est connue pour environ un quart des sites d'appel d'un
  gros moteur ; les classes sans méthode virtuelle sont seulement regroupées par la structure
  qu'elles partagent.
- Le code de bibliothèque n'est nommé que pour les runtimes dont on a les signatures (quatre
  versions de la chaîne MSVC) ; `fast-decomp libsig build` en fabrique d'autres à partir de
  n'importe quel programme qui a un PDB.
- Le code très optimisé garde des `goto`.
- Les heuristiques sont marquées `likely` et peuvent se tromper ; sur du C++ compilé par MSVC,
  les relecteurs ont encore trouvé des instructions fausses dans environ un texte sur dix,
  surtout sur les arguments d'appel.

## Documentation

[docs/README.md](docs/README.md) est l'index (en anglais) : le guide ([premiers pas](docs/guide/getting-started.md),
[lire la sortie](docs/guide/reading-output.md), [projets](docs/guide/projects.md),
[agents](docs/guide/agents.md), [validité](docs/guide/validity.md),
[dépannage](docs/guide/troubleshooting.md)), la référence ([commandes](docs/reference/CLI.md),
[protocole de session](docs/reference/SERVE.md), [format de projet](docs/reference/PROJECT.md)), et pour
les contributeurs l'[architecture](docs/ARCHITECTURE.md), [le corpus de test](docs/CONTRIBUTING.md),
l'[état](docs/STATUS.md) et le fonctionnement interne de chaque étape.

fast-decomp prolonge [open-decomp](https://github.com/DimitriFourny/open-decomp) (TypeScript),
qui a encore ce qui manque ici : Mach-O AArch64, un dialecte proche de Python, les métadonnées
Objective-C et Swift.

## Licence

[MIT](LICENSE). Les dépendances et les données de bibliothèque tirées des en-têtes système et des
runtimes gardent leurs propres conditions : [notices tierces](docs/THIRD-PARTY-NOTICES.md).
