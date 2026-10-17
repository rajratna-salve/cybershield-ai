import { AuthProvider } from './context/AuthContext';
import { AppShell } from './components/layout/AppShell';
import './App.css';

export function App() {
  return (
    <AuthProvider>
      <AppShell />
    </AuthProvider>
  );
}

export default App;
