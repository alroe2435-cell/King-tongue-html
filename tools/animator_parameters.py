def extract_animator_parameters(tree):
    parameters = (tree.get("m_AnimatorParameters", []) if isinstance(tree, dict)
                  else getattr(tree, "m_AnimatorParameters", []))
    result = []
    for parameter in parameters or []:
        if isinstance(parameter, dict):
            getter = parameter.get
        else:
            getter = lambda name, default=None: getattr(parameter, name, default)
        result.append({
            "name": getter("m_Name", getter("name", "")) or "",
            "type": getter("m_Type", getter("type", None)),
            "default_float": getter("m_DefaultFloat", None),
            "default_int": getter("m_DefaultInt", None),
            "default_bool": getter("m_DefaultBool", None),
        })
    return result
