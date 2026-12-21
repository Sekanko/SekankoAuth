package sekankodev.pl.sekankoauth.admin.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.Pageable;
import org.springframework.test.util.ReflectionTestUtils;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService.BlockResult;
import sekankodev.pl.sekankoauth.admin.service.AdminUserService.DeleteResult;
import sekankodev.pl.sekankoauth.role.Role;
import sekankodev.pl.sekankoauth.user.service.AccountDeletionService;
import sekankodev.pl.sekankoauth.user.model.SekankoUser;
import sekankodev.pl.sekankoauth.user.repository.SekankoUserRepository;
import sekankodev.pl.sekankoauth.user.event.AccountBlockedEvent;
import sekankodev.pl.sekankoauth.user.event.AccountUnblockedEvent;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AdminUserServiceTest {
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");

    @Mock
    private SekankoUserRepository userRepo;
    @Mock
    private ApplicationEventPublisher eventPublisher;
    @Mock
    private AccountDeletionService accountDeletionService;

    @InjectMocks
    private AdminUserService service;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(service, "adminRole", "ROLE_ADMIN");
    }

    private static SekankoUser user() {
        return new SekankoUser().setId(USER_ID).setLogin("johnny").setUsername("Johnny")
                .setEmail("j@x.pl").setEmailVerified(true);
    }

    @Nested
    class Search {

        @Test
        void normalizesTheQueryAndMapsRows() {
            when(userRepo.search(eq("jan"), any(Pageable.class))).thenReturn(List.of(user()));

            assertThat(service.search("  JaN ")).singleElement()
                    .hasFieldOrPropertyWithValue("login", "johnny")
                    .hasFieldOrPropertyWithValue("admin", false);
        }

        @Test
        void searchesEverythingForMissingQuery() {
            when(userRepo.search(eq(""), any(Pageable.class))).thenReturn(List.of());

            assertThat(service.search(null)).isEmpty();
        }

        @Test
        void limitsTheResultToOnePage() {
            when(userRepo.search(eq("x"), any(Pageable.class))).thenReturn(List.of());

            service.search("x");

            ArgumentCaptor<Pageable> page = ArgumentCaptor.forClass(Pageable.class);
            verify(userRepo).search(eq("x"), page.capture());
            assertThat(page.getValue().getPageSize()).isEqualTo(AdminUserService.PAGE_SIZE);
            assertThat(page.getValue().getPageNumber()).isZero();
        }

        @Test
        void marksAdminAccounts() {
            Role admin = new Role();
            admin.setName("ROLE_ADMIN");
            SekankoUser user = user();
            user.setRoles(Set.of(admin));
            when(userRepo.search(eq(""), any(Pageable.class))).thenReturn(List.of(user));

            assertThat(service.search("")).singleElement().hasFieldOrPropertyWithValue("admin", true);
        }
    }

    @Nested
    class Find {

        @Test
        void describesTheAccount() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user()));

            assertThat(service.find(USER_ID)).get()
                    .hasFieldOrPropertyWithValue("login", "johnny")
                    .hasFieldOrPropertyWithValue("admin", false);
        }

        @Test
        void isEmptyForUnknownAccount() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.find(USER_ID)).isEmpty();
        }
    }

    @Nested
    class Block {

        @Test
        void blocksWithTrimmedReasonAndPublishesEvent() {
            SekankoUser user = user();
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));

            assertThat(service.block(USER_ID, "root", "  spam  ")).isEqualTo(BlockResult.CHANGED);

            assertThat(user.isEnabled()).isFalse();
            assertThat(user.getBlockedReason()).isEqualTo("spam");
            assertThat(user.getBlockedAt()).isNotNull();
            verify(eventPublisher).publishEvent(new AccountBlockedEvent("johnny", "j@x.pl", "Johnny", "spam", "root"));
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"   ", "\t"})
        void requiresReason(String reason) {
            assertThat(service.block(USER_ID, "root", reason)).isEqualTo(BlockResult.REASON_REQUIRED);

            verifyNoInteractions(userRepo, eventPublisher);
        }

        @Test
        void refusesReasonLongerThanColumn() {
            assertThat(service.block(USER_ID, "root", "x".repeat(501))).isEqualTo(BlockResult.REASON_TOO_LONG);
            verifyNoInteractions(userRepo);
        }

        @Test
        void acceptsReasonOfMaximumLength() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user()));

            assertThat(service.block(USER_ID, "root", "x".repeat(500))).isEqualTo(BlockResult.CHANGED);
        }

        @Test
        void unknownAccountIsNotFound() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.block(USER_ID, "root", "spam")).isEqualTo(BlockResult.NOT_FOUND);
        }

        @Test
        void adminAccountCannotBeBlocked() {
            Role admin = new Role();
            admin.setName("ROLE_ADMIN");
            SekankoUser user = user();
            user.setRoles(Set.of(admin));
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));

            assertThat(service.block(USER_ID, "root", "spam")).isEqualTo(BlockResult.ADMIN_ACCOUNT);

            assertThat(user.isEnabled()).isTrue();
            verifyNoInteractions(eventPublisher);
        }

        @Test
        void alreadyBlockedAccountKeepsOriginalReasonAndPublishesNothing() {
            SekankoUser user = user().block("first", Instant.EPOCH);
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));

            assertThat(service.block(USER_ID, "root", "second")).isEqualTo(BlockResult.CHANGED);

            assertThat(user.getBlockedReason()).isEqualTo("first");
            verifyNoInteractions(eventPublisher);
        }
    }

    @Nested
    class Unblock {

        @Test
        void clearsBlockAndPublishesEvent() {
            SekankoUser user = user().block("spam", Instant.now());
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));

            assertThat(service.unblock(USER_ID, "root")).isEqualTo(BlockResult.CHANGED);

            assertThat(user.isEnabled()).isTrue();
            assertThat(user.getBlockedReason()).isNull();
            verify(eventPublisher).publishEvent(new AccountUnblockedEvent("johnny", "root"));
        }

        @Test
        void activeAccountPublishesNothing() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user()));

            assertThat(service.unblock(USER_ID, "root")).isEqualTo(BlockResult.CHANGED);

            verifyNoInteractions(eventPublisher);
        }

        @Test
        void unknownAccountIsNotFound() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.unblock(USER_ID, "root")).isEqualTo(BlockResult.NOT_FOUND);
        }
    }

    @Nested
    class Delete {

        @Test
        void deletesThroughTheSharedDeletionWithAdministratorAndTrimmedReason() {
            SekankoUser user = user();
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));

            assertThat(service.delete(USER_ID, "boss", " johnny ", "  spam  ")).isEqualTo(DeleteResult.DELETED);

            verify(accountDeletionService).delete(user, "boss", "spam");
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = "   ")
        void reasonIsOptional(String reason) {
            SekankoUser user = user();
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));

            assertThat(service.delete(USER_ID, "boss", "johnny", reason)).isEqualTo(DeleteResult.DELETED);

            verify(accountDeletionService).delete(user, "boss", null);
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = {"Johnny", "johnn", "someone"})
        void refusesWithoutTheExactLogin(String confirmation) {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user()));

            assertThat(service.delete(USER_ID, "boss", confirmation, null)).isEqualTo(DeleteResult.WRONG_CONFIRMATION);

            verifyNoInteractions(accountDeletionService);
        }

        @Test
        void refusesOwnAccount() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user()));

            assertThat(service.delete(USER_ID, "Johnny", "johnny", null)).isEqualTo(DeleteResult.OWN_ACCOUNT);

            verifyNoInteractions(accountDeletionService);
        }

        @Test
        void refusesAnotherAdministratorsAccount() {
            Role admin = new Role();
            admin.setName("ROLE_ADMIN");
            SekankoUser user = user();
            user.setRoles(Set.of(admin));
            when(userRepo.findById(USER_ID)).thenReturn(Optional.of(user));

            assertThat(service.delete(USER_ID, "boss", "johnny", null)).isEqualTo(DeleteResult.ADMIN_ACCOUNT);

            verifyNoInteractions(accountDeletionService);
        }

        @Test
        void refusesTooLongReason() {
            assertThat(service.delete(USER_ID, "boss", "johnny", "x".repeat(AdminUserService.MAX_REASON_LENGTH + 1)))
                    .isEqualTo(DeleteResult.REASON_TOO_LONG);

            verifyNoInteractions(userRepo, accountDeletionService);
        }

        @Test
        void reportsUnknownAccount() {
            when(userRepo.findById(USER_ID)).thenReturn(Optional.empty());

            assertThat(service.delete(USER_ID, "boss", "johnny", null)).isEqualTo(DeleteResult.NOT_FOUND);

            verifyNoInteractions(accountDeletionService);
        }
    }
}
