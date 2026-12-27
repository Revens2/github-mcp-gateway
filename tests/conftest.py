from github_gateway import oauth  # noqa: E402

# Chaque test recalcule l'empreinte de la phrase de consentement : au coût de production,
# c'était l'essentiel de la durée de la suite. Le vrai réglage reste vérifié ici.
assert oauth.ITERATIONS_PBKDF2 >= 600_000
oauth.ITERATIONS_PBKDF2 = 1_000
