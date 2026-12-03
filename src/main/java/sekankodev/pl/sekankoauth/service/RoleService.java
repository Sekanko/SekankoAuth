package sekankodev.pl.sekankoauth.service;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import sekankodev.pl.sekankoauth.exceptions.RoleNotFoundException;
import sekankodev.pl.sekankoauth.model.Role;
import sekankodev.pl.sekankoauth.repository.RoleRepository;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class RoleService {
    private final RoleRepository roleRepository;

    @Value("${sekanko.base.role}")
    private String baseRole;

    @Value("${sekanko.admin.role}")
    private String adminRole;

    public Role getBaseRole(){
        return getRole(baseRole);
    }

    public Role getAdminRole(){
        return getRole(adminRole);
    }

    private Role getRole(String roleName) {
        return roleRepository.findByName(roleName)
                .orElseThrow(() -> new RoleNotFoundException(roleName));
    }

}
